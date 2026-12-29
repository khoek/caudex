use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Write;
#[cfg(target_os = "linux")]
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use super::JobId;
use super::validation::is_valid_identifier;
use anyhow::{Context, Result, anyhow, bail};
use rustix::fs::{AtFlags, Gid, Mode, OFlags, Uid, chmodat, fchmod, fchown, mkdirat, openat};

const BUILD_USER: &str = "capulus-build";
const BUILD_GROUP: &str = "capulus-build";
#[cfg(target_os = "linux")]
const BUILD_HOME: &str = "/var/lib/capulus-build";
#[cfg(target_os = "macos")]
const BUILD_HOME: &str = "/private/var/lib/capulus-build";
#[cfg(target_os = "linux")]
const BUILD_SHELL: &str = "/usr/sbin/nologin";
#[cfg(target_os = "macos")]
const BUILD_SHELL: &str = "/usr/bin/false";
const SYSTEM_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnixAccount {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
    pub shell: PathBuf,
}

impl UnixAccount {
    pub fn by_uid(uid: u32) -> Result<Self> {
        lookup_passwd(uid, None)?.ok_or_else(|| anyhow!("no NSS account exists for UID {uid}"))
    }

    pub fn by_name(name: &str) -> Result<Option<Self>> {
        let name = CString::new(name).context("NSS account name contains a NUL byte")?;
        lookup_passwd(0, Some(&name))
    }

    pub fn is_member_of(&self, group: &str) -> Result<bool> {
        let group_id =
            unix_group_gid(group)?.ok_or_else(|| anyhow!("NSS group {group:?} does not exist"))?;
        if self.gid == group_id {
            return Ok(true);
        }
        let name =
            CString::new(self.name.as_str()).context("NSS account name contains a NUL byte")?;
        let mut count = 0;
        // SAFETY: this first call requests the required group count and writes no group IDs.
        unsafe {
            libc::getgrouplist(
                name.as_ptr(),
                self.gid as _,
                std::ptr::null_mut(),
                &mut count,
            );
        }
        if count <= 0 {
            return Ok(false);
        }
        let mut groups = vec![0; count as usize];
        // SAFETY: `groups` has the capacity reported by the preceding call and `name` is NUL-terminated.
        let result = unsafe {
            libc::getgrouplist(
                name.as_ptr(),
                self.gid as _,
                groups.as_mut_ptr(),
                &mut count,
            )
        };
        if result < 0 {
            bail!(
                "NSS supplementary group list changed while resolving {}",
                self.name
            );
        }
        groups.truncate(count as usize);
        #[cfg(target_os = "macos")]
        let group_id = i32::try_from(group_id)
            .context("Directory Services group ID is outside the supported range")?;
        Ok(groups.contains(&group_id))
    }

    pub fn validate_interactive(&self) -> Result<()> {
        if self.uid == 0 || self.uid < login_id_min("UID_MIN")? {
            bail!("UID {} is a root or system account", self.uid);
        }
        validate_absolute_normal_path(&self.home)?;
        if !self.home.is_dir() {
            bail!("NSS home directory does not exist: {}", self.home.display());
        }
        let shell = self.shell.file_name().and_then(|name| name.to_str());
        if matches!(shell, Some("nologin" | "false")) {
            bail!("NSS account {} is not an interactive login", self.name);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(super) fn command(&self, program: impl AsRef<OsStr>, working_directory: &Path) -> Command {
        let mut command = Command::new("/usr/bin/setpriv");
        command
            .env_clear()
            .env("HOME", &self.home)
            .env("USER", &self.name)
            .env("LOGNAME", &self.name)
            .env("SHELL", &self.shell)
            .env("PATH", SYSTEM_PATH)
            .env("LANG", "C.UTF-8")
            .args([
                format!("--reuid={}", self.uid),
                format!("--regid={}", self.gid),
                "--clear-groups".to_string(),
                "--".to_string(),
            ])
            .arg(program)
            .current_dir(working_directory)
            .stdin(Stdio::null());
        command
    }

    #[cfg(target_os = "macos")]
    pub(super) fn command(&self, program: impl AsRef<OsStr>, working_directory: &Path) -> Command {
        use std::os::unix::process::CommandExt;
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("HOME", &self.home)
            .env("USER", &self.name)
            .env("LOGNAME", &self.name)
            .env("SHELL", &self.shell)
            .env("PATH", SYSTEM_PATH)
            .env("LANG", "en_US.UTF-8")
            .current_dir(working_directory)
            .stdin(Stdio::null());
        let (uid, gid) = (self.uid, self.gid);
        // SAFETY: only async-signal-safe credential syscalls run between fork and exec.
        unsafe {
            command.pre_exec(move || {
                if libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setgid(gid) != 0
                    || libc::setuid(uid) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command
    }

    pub(super) fn create_file(&self, path: &Path, mode: u32) -> Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("failed to create {}", path.display()))?;
        fchown(
            &file,
            Some(Uid::from_raw(self.uid)),
            Some(Gid::from_raw(self.gid)),
        )
        .map_err(std::io::Error::from)
        .with_context(|| format!("failed to set ownership on {}", path.display()))?;
        fchmod(&file, Mode::from_raw_mode(mode as _))
            .map_err(std::io::Error::from)
            .with_context(|| format!("failed to set permissions on {}", path.display()))?;
        Ok(file)
    }

    pub(super) fn write_file(&self, path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
        let mut file = self.create_file(path, mode)?;
        file.write_all(bytes)?;
        file.sync_all().map_err(Into::into)
    }

    fn validate_build_account(&self) -> Result<()> {
        if self.uid == 0
            || self.gid == 0
            || self.uid >= login_id_min("UID_MIN")?
            || self.gid >= login_id_min("GID_MIN")?
        {
            bail!("{BUILD_USER} must be a non-root system account and group");
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub(super) struct BuildAccount {
    pub(super) account: UnixAccount,
    pub(super) cargo_tools_home: PathBuf,
    pub(super) rustup_home: PathBuf,
    pub(super) cache_home: PathBuf,
    pub(super) target_home: PathBuf,
    pub(super) jobs_home: PathBuf,
}

impl BuildAccount {
    fn home(&self) -> Result<&Path> {
        let home = self
            .cargo_tools_home
            .parent()
            .ok_or_else(|| anyhow!("Capulus cargo-tools directory has no parent"))?;
        validate_absolute_normal_path(home)?;
        for (path, name) in [
            (&self.cargo_tools_home, "cargo-tools"),
            (&self.rustup_home, "rustup"),
            (&self.cache_home, "cache"),
            (&self.target_home, "target"),
            (&self.jobs_home, "jobs"),
        ] {
            if path.parent() != Some(home) || path.file_name() != Some(OsStr::new(name)) {
                bail!("Capulus build paths do not share the canonical home layout");
            }
        }
        Ok(home)
    }

    fn private_directories(&self) -> [&Path; 4] {
        [
            &self.cargo_tools_home,
            &self.rustup_home,
            &self.cache_home,
            &self.target_home,
        ]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct DirectoryOwner {
    pub(super) uid: u32,
    pub(super) gid: u32,
}

impl DirectoryOwner {
    pub(super) const ROOT: Self = Self { uid: 0, gid: 0 };

    pub(super) fn of(account: &UnixAccount) -> Self {
        Self {
            uid: account.uid,
            gid: account.gid,
        }
    }
}

impl BuildAccount {
    pub(super) fn ensure() -> Result<Self> {
        require_root()?;
        prepare_state_parent()?;
        if UnixAccount::by_name(BUILD_USER)?.is_none() {
            create_build_account()?;
        }
        let account = UnixAccount::by_name(BUILD_USER)?
            .ok_or_else(|| anyhow!("shared Capulus build account was not created"))?;
        account.validate_build_account()?;
        if account.home != Path::new(BUILD_HOME)
            || account.shell != Path::new(BUILD_SHELL)
            || group_name(account.gid)?.as_deref() != Some(BUILD_GROUP)
        {
            bail!(
                "existing {BUILD_USER} account does not match the required home, shell, and primary group"
            );
        }
        let build = Self {
            account,
            cargo_tools_home: Path::new(BUILD_HOME).join("cargo-tools"),
            rustup_home: Path::new(BUILD_HOME).join("rustup"),
            cache_home: Path::new(BUILD_HOME).join("cache"),
            target_home: Path::new(BUILD_HOME).join("target"),
            jobs_home: Path::new(BUILD_HOME).join("jobs"),
        };
        build.ensure_layout_with(DirectoryOwner::ROOT)?;
        Ok(build)
    }

    fn ensure_layout_with(&self, boundary_owner: DirectoryOwner) -> Result<()> {
        let home_path = self.home()?;
        let (home, state) = self.ensure_home_boundary(home_path, boundary_owner)?;
        self.validate_home_entries(home_path, state, boundary_owner)?;
        for path in self.private_directories() {
            self.ensure_private_directory(path, boundary_owner)?;
        }
        self.ensure_jobs_directory(state, boundary_owner)?;
        home.sync_all()?;
        if state == BoundaryState::OwnershipSecured {
            set_directory_mode_and_sync(
                &home,
                0o711,
                "failed to finish creating the Capulus build home",
            )?;
        }
        Ok(())
    }

    fn ensure_home_boundary(
        &self,
        path: &Path,
        boundary_owner: DirectoryOwner,
    ) -> Result<(File, BoundaryState)> {
        let (directory, initializing) =
            open_or_create_restricted_directory(path, boundary_owner)
                .context("failed to open or create the Capulus build home")?;
        let state = if initializing {
            set_directory_owner_and_sync(
                &directory,
                boundary_owner,
                "failed to secure ownership of the Capulus build home",
            )?;
            open_real_directory(
                path.parent()
                    .expect("the build home has a validated parent"),
            )?
            .sync_all()?;
            BoundaryState::OwnershipSecured
        } else {
            BoundaryState::classify(
                DirectoryIdentity::from_metadata(&directory.metadata()?),
                boundary_owner,
            )?
        };
        Ok((directory, state))
    }

    fn validate_home_entries(
        &self,
        home: &Path,
        home_state: BoundaryState,
        boundary_owner: DirectoryOwner,
    ) -> Result<()> {
        for entry in fs::read_dir(home).context("failed to inspect the Capulus build home")? {
            let entry = entry?;
            let name = entry.file_name();
            let identity = DirectoryIdentity::from_metadata(&fs::symlink_metadata(entry.path())?);
            if self
                .private_directories()
                .iter()
                .any(|path| path.file_name() == Some(name.as_os_str()))
            {
                match PrivateDirectoryState::classify(
                    identity,
                    DirectoryOwner::of(&self.account),
                    boundary_owner,
                )
                .with_context(|| {
                    format!(
                        "Capulus private build directory has invalid type, ownership, or mode: {}",
                        entry.path().display()
                    )
                })? {
                    PrivateDirectoryState::Current => {
                        if home_state == BoundaryState::OwnershipSecured {
                            require_empty_directory(
                                &open_real_directory(&entry.path())?,
                                &entry.path(),
                            )?;
                        }
                    }
                    PrivateDirectoryState::CreationInterrupted => {
                        require_empty_directory(
                            &open_real_directory(&entry.path())?,
                            &entry.path(),
                        )?;
                    }
                }
            } else if self.jobs_home.file_name() == Some(name.as_os_str()) {
                let creation_restricted = identity.is_restricted_creation(boundary_owner);
                let jobs_state = if creation_restricted {
                    BoundaryState::OwnershipSecured
                } else {
                    BoundaryState::classify(identity, boundary_owner).with_context(|| {
                        format!(
                            "Capulus build jobs directory has invalid type, ownership, or mode: {}",
                            entry.path().display()
                        )
                    })?
                };
                if creation_restricted
                    || home_state == BoundaryState::OwnershipSecured
                    || jobs_state == BoundaryState::OwnershipSecured
                {
                    require_empty_directory(&open_real_directory(&entry.path())?, &entry.path())?;
                }
            } else {
                bail!(
                    "Capulus build home contains an unexpected top-level entry: {:?}",
                    name
                );
            }
        }
        Ok(())
    }

    fn ensure_private_directory(&self, path: &Path, boundary_owner: DirectoryOwner) -> Result<()> {
        let (directory, initializing) =
            open_or_create_restricted_directory(path, boundary_owner)
                .with_context(|| format!("failed to open or create {}", path.display()))?;
        let state = if initializing {
            PrivateDirectoryState::CreationInterrupted
        } else {
            PrivateDirectoryState::classify(
                DirectoryIdentity::from_metadata(&directory.metadata()?),
                DirectoryOwner::of(&self.account),
                boundary_owner,
            )?
        };
        match state {
            PrivateDirectoryState::Current => Ok(()),
            PrivateDirectoryState::CreationInterrupted => {
                require_empty_directory(&directory, path)?;
                set_directory_owner_and_sync(
                    &directory,
                    DirectoryOwner::of(&self.account),
                    &format!("failed to finish creating {}", path.display()),
                )
            }
        }
    }

    fn ensure_jobs_directory(
        &self,
        home_state: BoundaryState,
        boundary_owner: DirectoryOwner,
    ) -> Result<()> {
        let (directory, initializing) =
            open_or_create_restricted_directory(&self.jobs_home, boundary_owner)
                .context("failed to open or create the Capulus build jobs directory")?;
        let state = if initializing {
            set_directory_owner_and_sync(
                &directory,
                boundary_owner,
                "failed to secure ownership of the Capulus build jobs directory",
            )?;
            BoundaryState::OwnershipSecured
        } else {
            BoundaryState::classify(
                DirectoryIdentity::from_metadata(&directory.metadata()?),
                boundary_owner,
            )?
        };
        if home_state == BoundaryState::OwnershipSecured || state == BoundaryState::OwnershipSecured
        {
            require_empty_directory(&directory, &self.jobs_home)?;
        }
        if state == BoundaryState::OwnershipSecured {
            set_directory_mode_and_sync(
                &directory,
                0o711,
                "failed to finish creating the Capulus build jobs directory",
            )?;
        }
        Ok(())
    }

    pub(super) fn cargo(&self) -> PathBuf {
        self.cargo_tools_home.join("bin/cargo")
    }

    pub(super) fn rustup(&self) -> PathBuf {
        self.cargo_tools_home.join("bin/rustup")
    }

    pub(super) fn command(
        &self,
        program: impl AsRef<OsStr>,
        cargo_home: &Path,
        job_root: &Path,
    ) -> Command {
        let mut path = self.cargo_tools_home.join("bin").into_os_string();
        path.push(":");
        path.push(SYSTEM_PATH);
        let mut command = self.account.command(program, job_root);
        command
            .env("CARGO_HOME", cargo_home)
            .env("RUSTUP_HOME", &self.rustup_home)
            .env("CARGO_TARGET_DIR", &self.target_home)
            .env("PATH", path);
        command
    }

    pub(super) fn remove_orphaned_jobs(&self) -> Result<()> {
        for entry in fs::read_dir(&self.jobs_home)
            .with_context(|| format!("failed to inspect {}", self.jobs_home.display()))?
        {
            let entry = entry?;
            let name = entry.file_name();
            let name = name
                .to_str()
                .ok_or_else(|| anyhow!("Capulus build job has a non-UTF-8 name"))?;
            let Some((product, job)) = name.rsplit_once('-') else {
                bail!("Capulus build job has an invalid name: {name:?}");
            };
            if !is_valid_identifier(product) || JobId::parse(job).is_err() {
                bail!("Capulus build job has an invalid name: {name:?}");
            }
            let metadata = fs::symlink_metadata(entry.path())?;
            if !metadata.file_type().is_dir()
                || metadata.uid() != self.account.uid
                || metadata.gid() != self.account.gid
            {
                bail!("Capulus build job is not an owned real directory: {name:?}");
            }
            fs::remove_dir_all(entry.path())
                .with_context(|| format!("failed to remove orphaned Capulus build job {name}"))?;
        }
        File::open(&self.jobs_home)?.sync_all().map_err(Into::into)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct DirectoryIdentity {
    is_directory: bool,
    uid: u32,
    gid: u32,
    mode: u32,
}

impl DirectoryIdentity {
    pub(super) fn from_metadata(metadata: &fs::Metadata) -> Self {
        Self {
            is_directory: metadata.file_type().is_dir(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: metadata.permissions().mode() & 0o7777,
        }
    }

    pub(super) fn is_owned_directory(self, owner: DirectoryOwner, mode: u32) -> bool {
        self.is_directory_with_mode(mode) && self.uid == owner.uid && self.gid == owner.gid
    }

    pub(super) fn is_directory_with_mode(self, mode: u32) -> bool {
        self.is_directory && self.mode == mode
    }

    fn is_restricted_creation(self, owner: DirectoryOwner) -> bool {
        self.is_restricted(owner, 0o700)
    }

    pub(super) fn is_restricted(self, owner: DirectoryOwner, mode: u32) -> bool {
        self.is_directory
            && self.uid == owner.uid
            && self.gid == owner.gid
            && self.mode != mode
            && self.mode & !mode == 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BoundaryState {
    Current,
    OwnershipSecured,
}

impl BoundaryState {
    fn classify(identity: DirectoryIdentity, owner: DirectoryOwner) -> Result<Self> {
        if identity.is_owned_directory(owner, 0o711) {
            Ok(Self::Current)
        } else if identity.is_owned_directory(owner, 0o700) {
            Ok(Self::OwnershipSecured)
        } else {
            bail!("Capulus build boundary is neither current nor an empty interrupted creation")
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PrivateDirectoryState {
    Current,
    CreationInterrupted,
}

impl PrivateDirectoryState {
    fn classify(
        identity: DirectoryIdentity,
        current_owner: DirectoryOwner,
        boundary_owner: DirectoryOwner,
    ) -> Result<Self> {
        if identity.is_owned_directory(current_owner, 0o700) {
            Ok(Self::Current)
        } else if identity.is_owned_directory(boundary_owner, 0o700)
            || identity.is_restricted_creation(boundary_owner)
        {
            Ok(Self::CreationInterrupted)
        } else {
            bail!("Capulus private build directory is neither current nor an interrupted creation")
        }
    }
}

pub(super) fn require_root() -> Result<()> {
    if rustix::process::geteuid().is_root() {
        Ok(())
    } else {
        bail!("managed-system operation requires root")
    }
}

#[cfg(target_os = "linux")]
fn create_build_account() -> Result<()> {
    ensure_build_group()?;
    checked_command(
        Command::new("/usr/sbin/useradd").args([
            "--system",
            "--gid",
            BUILD_GROUP,
            "--home-dir",
            BUILD_HOME,
            "--no-create-home",
            "--shell",
            BUILD_SHELL,
            BUILD_USER,
        ]),
        "create shared Capulus build account",
    )
}

#[cfg(target_os = "macos")]
fn create_build_account() -> Result<()> {
    let gid = match unix_group_gid(BUILD_GROUP)? {
        Some(gid) => gid,
        None => {
            let gid = unused_directory_id("/Groups", "PrimaryGroupID")?;
            dscl_create(
                &format!("/Groups/{BUILD_GROUP}"),
                &[
                    ("PrimaryGroupID", gid.to_string()),
                    ("Password", "*".into()),
                ],
            )?;
            gid
        }
    };
    anyhow::ensure!(
        gid > 0 && gid < 500,
        "Capulus build group is not a system group"
    );
    let uid = unused_directory_id("/Users", "UniqueID")?;
    dscl_create(&format!("/Users/{BUILD_USER}"), &[
        ("UserShell", BUILD_SHELL.into()), ("Password", "*".into()), ("IsHidden", "1".into()),
        ("NFSHomeDirectory", BUILD_HOME.into()), ("PrimaryGroupID", gid.to_string()),
        ("UniqueID", uid.to_string()),
    ]).context("build-account creation failed; inspect and repair the retained Directory Services record before retrying")
}

#[cfg(target_os = "macos")]
fn unused_directory_id(records: &str, key: &str) -> Result<u32> {
    let output = crate::process::CaptureOptions::default().validate()?.run(
        Command::new("/usr/bin/dscl").args([".", "-list", records, key]),
        None,
    )?;
    anyhow::ensure!(
        output.status.success(),
        "cannot list Directory Services IDs: {}",
        output.stderr.trim()
    );
    available_system_id(&output.stdout)
}

#[cfg(any(target_os = "macos", test))]
fn available_system_id(records: &str) -> Result<u32> {
    let mut used = [false; 200];
    for line in records.lines() {
        let (name, value) = line
            .trim_end()
            .rsplit_once(char::is_whitespace)
            .filter(|(name, _)| !name.trim().is_empty())
            .context("invalid Directory Services record")?;
        let id = value
            .parse::<i64>()
            .with_context(|| format!("invalid Directory Services ID for {}", name.trim()))?;
        if (300..500).contains(&id) {
            used[id as usize - 300] = true;
        }
    }
    used.iter()
        .rposition(|taken| !taken)
        .map(|offset| offset as u32 + 300)
        .context("no unused system account ID")
}

#[cfg(target_os = "macos")]
fn dscl_create(record: &str, values: &[(&str, String)]) -> Result<()> {
    for (key, value) in values {
        checked_command(
            Command::new("/usr/bin/dscl").args([".", "-create", record, key, value]),
            "create Capulus Directory Services record",
        )?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn ensure_build_group() -> Result<()> {
    if unix_group_gid(BUILD_GROUP)?.is_some() {
        return Ok(());
    }
    checked_command(
        Command::new("/usr/sbin/groupadd").args(["--system", BUILD_GROUP]),
        "create shared Capulus build group",
    )
}

pub(super) fn ensure_owned_directory(path: &Path, account: &UnixAccount, mode: u32) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.file_type().is_dir() => {
            bail!(
                "managed directory path is not a real directory: {}",
                path.display()
            )
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder
                .create(path)
                .with_context(|| format!("failed to create {}", path.display()))?;
        }
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()));
        }
    }
    let directory =
        open_real_directory(path).with_context(|| format!("failed to open {}", path.display()))?;
    fchown(
        &directory,
        Some(Uid::from_raw(account.uid)),
        Some(Gid::from_raw(account.gid)),
    )
    .map_err(std::io::Error::from)
    .with_context(|| format!("failed to chown {}", path.display()))?;
    fchmod(&directory, Mode::from_raw_mode(mode as _))
        .map_err(std::io::Error::from)
        .with_context(|| format!("failed to chmod {}", path.display()))?;
    directory.sync_all().map_err(Into::into)
}

pub(super) fn prepare_state_parent() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let path = Path::new("/private/var/lib");
        if !path.try_exists()? {
            ensure_root_directory(path, 0o755)?;
        }
        let directory = open_real_directory(path)?;
        let metadata = directory.metadata()?;
        anyhow::ensure!(
            metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
            "managed state parent must be root-owned and not writable by other users"
        );
    }
    Ok(())
}

pub(super) fn ensure_root_directory(path: &Path, mode: u32) -> Result<()> {
    let (directory, initializing) =
        open_or_create_restricted_directory(path, DirectoryOwner::ROOT)?;
    let identity = DirectoryIdentity::from_metadata(&directory.metadata()?);
    if !identity.is_directory || identity.uid != 0 || identity.gid != 0 {
        bail!(
            "Capulus path is not a root-owned real directory: {}",
            path.display()
        );
    }
    fchmod(&directory, Mode::from_raw_mode(mode as _)).map_err(std::io::Error::from)?;
    directory.sync_all()?;
    if initializing {
        open_real_directory(path.parent().expect("managed directories have a parent"))?
            .sync_all()?;
    }
    Ok(())
}

fn open_or_create_restricted_directory(
    path: &Path,
    boundary_owner: DirectoryOwner,
) -> Result<(File, bool)> {
    open_or_create_restricted_directory_with(path, boundary_owner, || Ok(()))
}

fn open_or_create_restricted_directory_with(
    path: &Path,
    boundary_owner: DirectoryOwner,
    after_mkdir: impl FnOnce() -> Result<()>,
) -> Result<(File, bool)> {
    let parent_path = path
        .parent()
        .ok_or_else(|| anyhow!("managed directory has no parent: {}", path.display()))?;
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("managed directory has no name: {}", path.display()))?;
    let parent = open_real_directory(parent_path)
        .with_context(|| format!("failed to open {}", parent_path.display()))?;
    let created = match mkdirat(&parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) => true,
        Err(rustix::io::Errno::EXIST) => false,
        Err(error) => return Err(std::io::Error::from(error).into()),
    };
    if created {
        after_mkdir()?;
        chmodat(&parent, name, Mode::from_raw_mode(0o700), AtFlags::empty())
            .map_err(std::io::Error::from)
            .with_context(|| format!("failed to normalize {}", path.display()))?;
    }
    let directory = open_directory_at(&parent, name)
        .with_context(|| format!("failed to open {}", path.display()))?;
    if created {
        // BSD filesystems inherit the parent's group even without its setgid bit.
        // Only normalize a directory created by this invocation; an existing
        // directory must pass the ownership checks without being taken over.
        set_directory_owner_and_sync(
            &directory,
            boundary_owner,
            &format!("failed to normalize ownership of {}", path.display()),
        )?;
    }
    if !created
        && DirectoryIdentity::from_metadata(&directory.metadata()?)
            .is_restricted_creation(boundary_owner)
    {
        require_empty_directory(&directory, path)?;
        set_directory_mode_and_sync(
            &directory,
            0o700,
            &format!("failed to resume creating {}", path.display()),
        )?;
        return Ok((directory, true));
    }
    Ok((directory, created))
}

pub(super) fn open_directory_at(parent: &File, name: &OsStr) -> Result<File> {
    openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|error| std::io::Error::from(error).into())
}

#[cfg(target_os = "linux")]
pub(super) fn require_empty_directory(directory: &File, path: &Path) -> Result<()> {
    let mut buffer = [MaybeUninit::uninit(); 4096];
    let mut entries = rustix::fs::RawDir::new(directory, &mut buffer);
    while let Some(entry) = entries.next() {
        let entry = entry.map_err(std::io::Error::from)?;
        if !matches!(entry.file_name().to_bytes(), b"." | b"..") {
            bail!(
                "interrupted Capulus directory creation is not empty: {}",
                path.display()
            );
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) fn require_empty_directory(directory: &File, path: &Path) -> Result<()> {
    use std::os::fd::{AsRawFd, IntoRawFd};
    let descriptor = rustix::io::dup(directory).map_err(std::io::Error::from)?;
    // SAFETY: fdopendir takes ownership only on success; the RAII wrapper closes the DIR.
    let stream = unsafe { libc::fdopendir(descriptor.as_raw_fd()) };
    anyhow::ensure!(
        !stream.is_null(),
        "open directory stream: {}",
        std::io::Error::last_os_error()
    );
    let _ = descriptor.into_raw_fd();
    struct Directory(*mut libc::DIR);
    impl Drop for Directory {
        fn drop(&mut self) {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let stream = Directory(stream);
    loop {
        // SAFETY: errno belongs to this thread and readdir's pointer lives until the next call.
        let entry = unsafe {
            *libc::__error() = 0;
            libc::readdir(stream.0)
        };
        if entry.is_null() {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(0) {
                return Err(error.into());
            }
            return Ok(());
        }
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        anyhow::ensure!(
            matches!(name.to_bytes(), b"." | b".."),
            "interrupted Capulus directory creation is not empty: {}",
            path.display()
        );
    }
}

pub(super) fn open_real_directory(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(Into::into)
}

pub(super) fn set_directory_owner_and_sync(
    directory: &File,
    owner: DirectoryOwner,
    context: &str,
) -> Result<()> {
    fchown(
        directory,
        Some(Uid::from_raw(owner.uid)),
        Some(Gid::from_raw(owner.gid)),
    )
    .map_err(std::io::Error::from)
    .with_context(|| context.to_owned())?;
    directory.sync_all().map_err(Into::into)
}

pub(super) fn set_directory_mode_and_sync(
    directory: &File,
    mode: u32,
    context: &str,
) -> Result<()> {
    fchmod(directory, Mode::from_raw_mode(mode as _))
        .map_err(std::io::Error::from)
        .with_context(|| context.to_owned())?;
    directory.sync_all().map_err(Into::into)
}

fn checked_command(command: &mut Command, action: &str) -> Result<()> {
    let output = crate::process::CaptureOptions::default()
        .validate()?
        .run(command, None)
        .with_context(|| format!("failed to {action}"))?;
    if output.status.success() {
        return Ok(());
    }
    let detail = if output.stderr.is_empty() {
        &output.stdout
    } else {
        &output.stderr
    };
    bail!("failed to {action}: {}", detail.trim())
}

fn lookup_passwd(uid: u32, name: Option<&CStr>) -> Result<Option<UnixAccount>> {
    let mut buffer = vec![0_u8; passwd_buffer_len()];
    let mut passwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    // SAFETY: every pointer references live writable storage for the duration of the reentrant NSS
    // call. A non-null result points to `passwd`, whose string fields point into `buffer`.
    let status = unsafe {
        match name {
            Some(name) => libc::getpwnam_r(
                name.as_ptr(),
                passwd.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            ),
            None => libc::getpwuid_r(
                uid,
                passwd.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            ),
        }
    };
    if nss_not_found(status) {
        return Ok(None);
    }
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status)).context("NSS account lookup failed");
    }
    if result.is_null() {
        return Ok(None);
    }
    // SAFETY: successful NSS lookup initialized `passwd` and its fields remain backed by `buffer`.
    let passwd = unsafe { passwd.assume_init() };
    Ok(Some(UnixAccount {
        name: c_string(passwd.pw_name, "account name")?,
        uid: passwd.pw_uid,
        gid: passwd.pw_gid,
        home: PathBuf::from(c_os_string(passwd.pw_dir, "account home")?),
        shell: PathBuf::from(c_os_string(passwd.pw_shell, "account shell")?),
    }))
}

pub fn unix_group_gid(name: &str) -> Result<Option<u32>> {
    let name = CString::new(name).context("NSS group name contains a NUL byte")?;
    lookup_group(Some(&name), 0).map(|group| group.map(|(gid, _)| gid))
}

fn group_name(gid: u32) -> Result<Option<String>> {
    lookup_group(None, gid).map(|group| group.map(|(_, name)| name))
}

fn lookup_group(name: Option<&CStr>, gid: u32) -> Result<Option<(u32, String)>> {
    let mut buffer = vec![0_u8; passwd_buffer_len()];
    let mut group = std::mem::MaybeUninit::<libc::group>::uninit();
    let mut result = std::ptr::null_mut();
    // SAFETY: arguments reference valid storage for the complete reentrant NSS lookup.
    let status = unsafe {
        match name {
            Some(name) => libc::getgrnam_r(
                name.as_ptr(),
                group.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            ),
            None => libc::getgrgid_r(
                gid,
                group.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            ),
        }
    };
    if nss_not_found(status) {
        return Ok(None);
    }
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status)).context("NSS group lookup failed");
    }
    if result.is_null() {
        return Ok(None);
    }
    // SAFETY: successful NSS lookup initialized `group` with strings backed by `buffer`.
    let group = unsafe { group.assume_init() };
    Ok(Some((group.gr_gid, c_string(group.gr_name, "group name")?)))
}

fn nss_not_found(status: libc::c_int) -> bool {
    matches!(status, libc::ENOENT | libc::ESRCH)
}

fn c_string(pointer: *const libc::c_char, field: &str) -> Result<String> {
    // SAFETY: NSS guarantees non-null, NUL-terminated string fields on a successful lookup.
    let bytes = unsafe { CStr::from_ptr(pointer) }.to_bytes();
    String::from_utf8(bytes.to_vec()).with_context(|| format!("NSS {field} is not UTF-8"))
}

fn c_os_string(pointer: *const libc::c_char, field: &str) -> Result<std::ffi::OsString> {
    if pointer.is_null() {
        bail!("NSS {field} is null");
    }
    // SAFETY: NSS guarantees NUL-terminated string fields on a successful lookup.
    Ok(std::ffi::OsStr::from_bytes(unsafe { CStr::from_ptr(pointer) }.to_bytes()).to_owned())
}

fn passwd_buffer_len() -> usize {
    // SAFETY: sysconf has no memory-safety preconditions.
    match unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) } {
        value if value > 0 => value as usize,
        _ => 16 * 1024,
    }
}

#[cfg(target_os = "macos")]
fn login_id_min(name: &str) -> Result<u32> {
    match name {
        "UID_MIN" | "GID_MIN" => Ok(500),
        _ => bail!("unknown account boundary {name}"),
    }
}

#[cfg(target_os = "linux")]
fn login_id_min(name: &str) -> Result<u32> {
    let contents =
        fs::read_to_string("/etc/login.defs").context("failed to read /etc/login.defs")?;
    for line in contents.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let mut fields = line.split_whitespace();
        if fields.next() == Some(name) {
            return fields
                .next()
                .ok_or_else(|| anyhow!("{name} has no value in /etc/login.defs"))?
                .parse()
                .with_context(|| format!("{name} is invalid in /etc/login.defs"));
        }
    }
    bail!("/etc/login.defs does not define {name}")
}

fn validate_absolute_normal_path(path: &Path) -> Result<()> {
    if !path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::CurDir | Component::Prefix(_)
            )
        })
    {
        bail!("path must be absolute and normalized: {}", path.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn system_directory_services_records_are_readable() {
        for (records, key) in [("/Groups", "PrimaryGroupID"), ("/Users", "UniqueID")] {
            assert!((300..500).contains(&unused_directory_id(records, key).unwrap()));
        }
    }

    #[test]
    fn directory_services_only_reserves_ids_in_the_system_pool() {
        let records = "nobody   -2\nnogroup -1\nroot 0\nuser 501\nSystem User  499 \nother\t497\n";
        assert_eq!(available_system_id(records).unwrap(), 498);
        assert!(available_system_id("broken 49x").is_err());
        assert!(available_system_id("499").is_err());
        let mut records = (301..500)
            .map(|id| format!("user{id} {id}\n"))
            .collect::<String>();
        assert_eq!(available_system_id(&records).unwrap(), 300);
        records.push_str("last 300");
        assert!(available_system_id(&records).is_err());
    }

    #[test]
    fn build_commands_work_in_the_private_job_without_changing_home() {
        let temporary = tempfile::tempdir().unwrap();
        let build = test_build(temporary.path().join("capulus-build"));
        build.ensure_layout().unwrap();
        let job = build.jobs_home.join("example");
        create_test_directory(&job, 0o700);
        for (program, cargo_home) in [
            (build.cargo(), job.join("cargo")),
            (build.rustup(), build.cargo_tools_home.clone()),
            (PathBuf::from("/usr/bin/find"), job.join("cargo")),
        ] {
            let command = build.command(program, &cargo_home, &job);
            assert_eq!(command.get_current_dir(), Some(job.as_path()));
            assert!(
                command
                    .get_envs()
                    .any(|(key, value)| key == "HOME"
                        && value == Some(build.account.home.as_os_str()))
            );
        }
        assert_mode(&build.home, 0o711);
        assert_mode(&build.jobs_home, 0o711);
    }

    #[test]
    fn current_account_round_trips_through_nss() {
        let uid = rustix::process::getuid().as_raw();
        let by_uid = UnixAccount::by_uid(uid).unwrap();
        assert_eq!(UnixAccount::by_name(&by_uid.name).unwrap(), Some(by_uid));
    }

    #[test]
    fn missing_nss_accounts_and_groups_are_not_operational_errors() {
        assert!(
            UnixAccount::by_name("capulus-test-account-does-not-exist")
                .unwrap()
                .is_none()
        );
        assert!(
            unix_group_gid("capulus-test-group-does-not-exist")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn account_command_uses_one_exact_setpriv_boundary() {
        let account = UnixAccount::by_uid(rustix::process::getuid().as_raw()).unwrap();
        let command = account.command("/bin/true", &account.home);
        let arguments = command
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>();

        assert_eq!(command.get_program(), OsStr::new("/usr/bin/setpriv"));
        assert!(arguments.contains(&format!("--reuid={}", account.uid)));
        assert!(arguments.contains(&format!("--regid={}", account.gid)));
        assert!(arguments.contains(&"--clear-groups".to_string()));
        assert!(!arguments.contains(&"--reset-env".to_string()));
        assert_eq!(command.get_current_dir(), Some(account.home.as_path()));
        assert_eq!(
            command
                .get_envs()
                .find_map(|(name, value)| (name == "HOME").then_some(value))
                .flatten(),
            Some(account.home.as_os_str())
        );
    }

    #[test]
    fn build_boundaries_accept_only_current_and_interrupted_states() {
        let build_owner = DirectoryOwner { uid: 997, gid: 973 };
        assert_eq!(
            classify_test_boundary(0, 0, 0o711).unwrap(),
            BoundaryState::Current
        );
        assert_eq!(
            classify_test_boundary(0, 0, 0o700).unwrap(),
            BoundaryState::OwnershipSecured
        );
        assert!(classify_test_boundary(build_owner.uid, build_owner.gid, 0o700).is_err());
        assert_eq!(
            PrivateDirectoryState::classify(
                DirectoryIdentity {
                    is_directory: true,
                    uid: build_owner.uid,
                    gid: build_owner.gid,
                    mode: 0o700,
                },
                build_owner,
                DirectoryOwner::ROOT,
            )
            .unwrap(),
            PrivateDirectoryState::Current
        );
        assert_eq!(
            PrivateDirectoryState::classify(
                DirectoryIdentity {
                    is_directory: true,
                    uid: 0,
                    gid: 0,
                    mode: 0o700,
                },
                build_owner,
                DirectoryOwner::ROOT,
            )
            .unwrap(),
            PrivateDirectoryState::CreationInterrupted
        );
        for mode in [0o000, 0o100, 0o300, 0o500, 0o600] {
            assert!(
                DirectoryIdentity {
                    is_directory: true,
                    uid: 0,
                    gid: 0,
                    mode,
                }
                .is_restricted_creation(DirectoryOwner::ROOT)
            );
        }
        for mode in [0o700, 0o701, 0o711, 0o1700] {
            assert!(
                !DirectoryIdentity {
                    is_directory: true,
                    uid: 0,
                    gid: 0,
                    mode,
                }
                .is_restricted_creation(DirectoryOwner::ROOT)
            );
        }
        for (is_directory, uid, gid, mode) in [
            (false, 0, 0, 0o711),
            (true, 0, 0, 0o755),
            (true, 0, 0, 0o701),
            (true, build_owner.uid, build_owner.gid, 0o711),
            (true, 1234, build_owner.gid, 0o700),
        ] {
            assert!(
                BoundaryState::classify(
                    DirectoryIdentity {
                        is_directory,
                        uid,
                        gid,
                        mode,
                    },
                    DirectoryOwner::ROOT,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn build_paths_require_one_canonical_home() {
        let temporary = tempfile::tempdir().unwrap();
        let mut build = test_build(temporary.path().join("capulus-build")).build;
        assert_eq!(
            build.home().unwrap(),
            temporary.path().join("capulus-build")
        );
        build.jobs_home = temporary.path().join("other/jobs");
        assert!(build.home().is_err());
    }

    #[test]
    fn nonempty_interrupted_layout_is_rejected_without_mutation() {
        let temporary = tempfile::tempdir().unwrap();
        let build = test_build(temporary.path().join("capulus-build"));
        create_layout(&build, 0o700, 0o700);
        fs::write(build.cache_home.join("legacy-cache"), b"cache").unwrap();
        let inodes = layout_inodes(&build);

        assert!(build.ensure_layout().is_err());
        assert_mode(&build.home, 0o700);
        assert_eq!(layout_inodes(&build), inodes);
        assert_eq!(
            fs::read(build.cache_home.join("legacy-cache")).unwrap(),
            b"cache"
        );
    }

    #[test]
    fn empty_interrupted_creation_resumes_after_each_jobs_boundary_transition() {
        let temporary = tempfile::tempdir().unwrap();
        for (name, jobs_mode) in [("jobs-ownership-secured", 0o700), ("jobs-current", 0o711)] {
            let build = test_build(temporary.path().join(name));
            create_layout(&build, 0o700, jobs_mode);
            set_test_owner(&build.home, build.boundary_owner);
            set_test_owner(&build.jobs_home, build.boundary_owner);

            build.ensure_layout().unwrap();
            assert_current_layout(&build);
        }
    }

    #[test]
    fn current_layout_completes_missing_known_directories() {
        let temporary = tempfile::tempdir().unwrap();
        let build = test_build(temporary.path().join("capulus-build"));
        create_test_directory(&build.home, 0o711);
        set_test_owner(&build.home, build.boundary_owner);
        for path in build.private_directories().into_iter().take(2) {
            create_test_directory(path, 0o700);
        }

        build.ensure_layout().unwrap();
        assert_current_layout(&build);

        let build = test_build(temporary.path().join("jobs-creation-interrupted"));
        create_layout(&build, 0o711, 0o500);
        set_test_owner(&build.jobs_home, build.boundary_owner);
        build.ensure_layout().unwrap();
        assert_current_layout(&build);
    }

    #[test]
    fn private_directory_creation_resumes_from_the_restricted_boundary_owner_state() {
        let temporary = tempfile::tempdir().unwrap();
        let build = test_build(temporary.path().join("capulus-build"));
        create_test_directory(&build.home, 0o700);
        set_test_owner(&build.home, build.boundary_owner);
        create_test_directory(&build.cache_home, 0o500);
        set_test_owner(&build.cache_home, build.boundary_owner);
        let inode = fs::symlink_metadata(&build.cache_home).unwrap().ino();

        build.ensure_private_directory(&build.cache_home).unwrap();

        assert_owned_mode(&build.cache_home, DirectoryOwner::of(&build.account), 0o700);
        assert_eq!(
            fs::symlink_metadata(&build.cache_home).unwrap().ino(),
            inode
        );
    }

    #[test]
    fn interrupted_private_directory_creation_must_still_be_empty() {
        let temporary = tempfile::tempdir().unwrap();
        let build = test_build(temporary.path().join("capulus-build"));
        create_test_directory(&build.home, 0o700);
        set_test_owner(&build.home, build.boundary_owner);
        create_test_directory(&build.cache_home, 0o700);
        set_test_owner(&build.cache_home, build.boundary_owner);
        fs::write(build.cache_home.join("unexpected"), b"data").unwrap();
        fs::set_permissions(&build.cache_home, fs::Permissions::from_mode(0o500)).unwrap();

        assert!(build.ensure_private_directory(&build.cache_home).is_err());
    }

    #[test]
    fn restricted_creation_and_interrupted_retry_are_umask_independent() {
        const CHILD: &str = "CAPULUS_RESTRICTIVE_UMASK_TEST";
        if std::env::var_os(CHILD).is_some() {
            let temporary = tempfile::tempdir().unwrap();
            // SAFETY: the filtered child test runs alone and exits without returning to callers.
            unsafe { libc::umask(0o777) };
            let build = test_build(temporary.path().join("capulus-build"));
            build.ensure_layout().unwrap();
            assert_current_layout(&build);

            // SAFETY: this remains the same isolated child test.
            unsafe { libc::umask(0o200) };
            let interrupted = temporary.path().join("interrupted");
            let owner = DirectoryOwner::of(&build.account);
            assert!(
                open_or_create_restricted_directory_with(&interrupted, owner, || {
                    bail!("injected post-mkdir failure")
                })
                .is_err()
            );
            assert_mode(&interrupted, 0o500);
            let (directory, initializing) =
                open_or_create_restricted_directory(&interrupted, owner).unwrap();
            assert!(initializing);
            assert!(
                DirectoryIdentity::from_metadata(&directory.metadata().unwrap())
                    .is_owned_directory(owner, 0o700)
            );
            return;
        }

        let status = Command::new(std::env::current_exe().unwrap())
            .arg("restricted_creation_and_interrupted_retry_are_umask_independent")
            .arg("--test-threads=1")
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn newly_created_directory_normalizes_inherited_group() {
        if !rustix::process::geteuid().is_root() {
            eprintln!("requires root to exercise inherited gid 1");
            return;
        }
        let temporary = tempfile::tempdir().unwrap();
        let parent = temporary.path().join("parent");
        create_test_directory(&parent, 0o700);
        set_test_owner(&parent, DirectoryOwner { uid: 0, gid: 1 });
        // Linux needs setgid to emulate BSD group inheritance.
        #[cfg(target_os = "linux")]
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o2700)).unwrap();
        let path = parent.join("capulus");
        let (directory, initializing) =
            open_or_create_restricted_directory_with(&path, DirectoryOwner::ROOT, || {
                assert_eq!(fs::symlink_metadata(&path)?.gid(), 1);
                Ok(())
            })
            .unwrap();
        assert!(initializing);
        assert!(
            DirectoryIdentity::from_metadata(&directory.metadata().unwrap())
                .is_owned_directory(DirectoryOwner::ROOT, 0o700)
        );
        let inode = directory.metadata().unwrap().ino();
        ensure_root_directory(&path, 0o755).unwrap();
        assert_owned_mode(&path, DirectoryOwner::ROOT, 0o755);
        assert_eq!(fs::symlink_metadata(&path).unwrap().ino(), inode);
        assert_eq!(fs::symlink_metadata(&parent).unwrap().gid(), 1);
    }

    #[test]
    fn interrupted_inherited_group_creation_is_not_taken_over_on_retry() {
        if !rustix::process::geteuid().is_root() {
            eprintln!("requires root to exercise inherited gid 1");
            return;
        }
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("interrupted");
        assert!(
            open_or_create_restricted_directory_with(&path, DirectoryOwner::ROOT, || {
                set_test_owner(&path, DirectoryOwner { uid: 0, gid: 1 });
                bail!("injected failure before ownership normalization")
            },)
            .is_err()
        );
        let before = fs::symlink_metadata(&path).unwrap();
        assert!(ensure_root_directory(&path, 0o755).is_err());
        let after = fs::symlink_metadata(&path).unwrap();
        assert_eq!(
            (after.uid(), after.gid(), after.mode(), after.ino()),
            (before.uid(), before.gid(), before.mode(), before.ino())
        );
    }

    #[test]
    fn existing_root_directory_ownership_and_contents_are_preserved() {
        if !rustix::process::geteuid().is_root() {
            eprintln!("requires root to exercise foreign ownership");
            return;
        }
        let temporary = tempfile::tempdir().unwrap();
        for (name, owner) in [
            ("wrong-group", DirectoryOwner { uid: 0, gid: 1 }),
            ("wrong-user", DirectoryOwner { uid: 1, gid: 0 }),
            ("trusted", DirectoryOwner::ROOT),
        ] {
            let path = temporary.path().join(name);
            create_test_directory(&path, 0o700);
            fs::write(path.join("retained"), b"data").unwrap();
            set_test_owner(&path, owner);
            let before = fs::symlink_metadata(&path).unwrap();
            assert_eq!(
                ensure_root_directory(&path, 0o700).is_ok(),
                owner == DirectoryOwner::ROOT
            );
            let after = fs::symlink_metadata(&path).unwrap();
            assert_eq!(
                (after.uid(), after.gid(), after.mode(), after.ino()),
                (before.uid(), before.gid(), before.mode(), before.ino())
            );
            assert_eq!(fs::read(path.join("retained")).unwrap(), b"data");
        }
    }

    #[test]
    fn existing_symlink_is_rejected_without_changing_its_target() {
        let temporary = tempfile::tempdir().unwrap();
        let target = temporary.path().join("target");
        create_test_directory(&target, 0o700);
        let path = temporary.path().join("link");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let before = fs::symlink_metadata(&target).unwrap();
        let owner = DirectoryOwner {
            uid: before.uid(),
            gid: before.gid(),
        };
        assert!(open_or_create_restricted_directory(&path, owner).is_err());
        let after = fs::symlink_metadata(&target).unwrap();
        assert_eq!(
            (after.uid(), after.gid(), after.mode(), after.ino()),
            (before.uid(), before.gid(), before.mode(), before.ino())
        );
        assert!(
            fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn invalid_layouts_are_rejected_before_the_final_boundary_transition() {
        let temporary = tempfile::tempdir().unwrap();
        let build = test_build(temporary.path().join("invalid-home-mode"));
        create_layout(&build, 0o755, 0o700);
        assert!(build.ensure_layout().is_err());
        assert_mode(&build.home, 0o755);

        let build = test_build(temporary.path().join("nonempty-restricted-home"));
        create_test_directory(&build.home, 0o700);
        fs::write(build.home.join("unexpected"), b"data").unwrap();
        set_test_owner(&build.home, build.boundary_owner);
        fs::set_permissions(&build.home, fs::Permissions::from_mode(0o500)).unwrap();
        assert!(build.ensure_layout().is_err());
        assert_mode(&build.home, 0o500);

        let build = test_build(temporary.path().join("unexpected-entry"));
        create_layout(&build, 0o700, 0o700);
        fs::write(build.home.join("unexpected"), b"unmanaged").unwrap();
        assert!(build.ensure_layout().is_err());
        assert_mode(&build.home, 0o700);

        let build = test_build(temporary.path().join("invalid-private"));
        create_layout(&build, 0o700, 0o700);
        fs::set_permissions(&build.cache_home, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(build.ensure_layout().is_err());
        assert_mode(&build.home, 0o700);

        let build = test_build(temporary.path().join("nonempty-restricted-private"));
        create_layout(&build, 0o700, 0o700);
        fs::write(build.cache_home.join("unexpected"), b"data").unwrap();
        set_test_owner(&build.cache_home, build.boundary_owner);
        fs::set_permissions(&build.cache_home, fs::Permissions::from_mode(0o500)).unwrap();
        assert!(build.ensure_layout().is_err());
        assert_mode(&build.cache_home, 0o500);

        let build = test_build(temporary.path().join("private-file"));
        create_layout(&build, 0o700, 0o700);
        fs::remove_dir(&build.cache_home).unwrap();
        fs::write(&build.cache_home, b"not a directory").unwrap();
        assert!(build.ensure_layout().is_err());
        assert_mode(&build.home, 0o700);

        let build = test_build(temporary.path().join("private-symlink"));
        create_layout(&build, 0o700, 0o700);
        fs::remove_dir(&build.cache_home).unwrap();
        std::os::unix::fs::symlink(&build.rustup_home, &build.cache_home).unwrap();
        assert!(build.ensure_layout().is_err());
        assert_mode(&build.home, 0o700);

        let build = test_build(temporary.path().join("nonempty-current-jobs-creation"));
        create_layout(&build, 0o711, 0o700);
        set_test_owner(&build.jobs_home, build.boundary_owner);
        fs::write(build.jobs_home.join("unexpected"), b"data").unwrap();
        assert!(build.ensure_layout().is_err());
        assert_mode(&build.jobs_home, 0o700);

        let build = test_build(temporary.path().join("invalid-interrupted-jobs"));
        create_layout(&build, 0o700, 0o755);
        assert!(build.ensure_layout().is_err());
        assert_mode(&build.home, 0o700);
        assert_mode(&build.jobs_home, 0o755);
    }

    fn classify_test_boundary(uid: u32, gid: u32, mode: u32) -> Result<BoundaryState> {
        BoundaryState::classify(
            DirectoryIdentity {
                is_directory: true,
                uid,
                gid,
                mode,
            },
            DirectoryOwner::ROOT,
        )
    }

    struct TestBuild {
        build: BuildAccount,
        home: PathBuf,
        boundary_owner: DirectoryOwner,
    }

    impl std::ops::Deref for TestBuild {
        type Target = BuildAccount;

        fn deref(&self) -> &Self::Target {
            &self.build
        }
    }

    impl TestBuild {
        fn ensure_layout(&self) -> Result<()> {
            self.build.ensure_layout_with(self.boundary_owner)
        }

        fn ensure_private_directory(&self, path: &Path) -> Result<()> {
            self.build
                .ensure_private_directory(path, self.boundary_owner)
        }
    }

    fn test_build(home: PathBuf) -> TestBuild {
        let account = UnixAccount::by_uid(rustix::process::geteuid().as_raw()).unwrap();
        let boundary_owner = DirectoryOwner::of(&account);
        let build = BuildAccount {
            account,
            cargo_tools_home: home.join("cargo-tools"),
            rustup_home: home.join("rustup"),
            cache_home: home.join("cache"),
            target_home: home.join("target"),
            jobs_home: home.join("jobs"),
        };
        TestBuild {
            build,
            home,
            boundary_owner,
        }
    }

    fn create_layout(build: &TestBuild, home_mode: u32, jobs_mode: u32) {
        create_test_directory(&build.home, home_mode);
        if home_mode == 0o711 {
            set_test_owner(&build.home, build.boundary_owner);
        }
        for path in build.private_directories() {
            create_test_directory(path, 0o700);
        }
        create_test_directory(&build.jobs_home, jobs_mode);
        if jobs_mode == 0o711 {
            set_test_owner(&build.jobs_home, build.boundary_owner);
        }
    }

    fn create_test_directory(path: &Path, mode: u32) {
        let mut builder = DirBuilder::new();
        builder.mode(mode).create(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn set_test_owner(path: &Path, owner: DirectoryOwner) {
        set_directory_owner_and_sync(&open_real_directory(path).unwrap(), owner, "test ownership")
            .unwrap();
    }

    fn assert_current_layout(build: &TestBuild) {
        assert_owned_mode(&build.home, build.boundary_owner, 0o711);
        for path in build.private_directories() {
            assert_owned_mode(path, DirectoryOwner::of(&build.account), 0o700);
        }
        assert_owned_mode(&build.jobs_home, build.boundary_owner, 0o711);
    }

    fn assert_owned_mode(path: &Path, owner: DirectoryOwner, mode: u32) {
        let identity = DirectoryIdentity::from_metadata(&fs::symlink_metadata(path).unwrap());
        assert!(identity.is_owned_directory(owner, mode));
    }

    fn assert_mode(path: &Path, mode: u32) {
        assert_eq!(
            fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777,
            mode
        );
    }

    fn layout_inodes(build: &TestBuild) -> Vec<u64> {
        std::iter::once(build.home.as_path())
            .chain(build.private_directories())
            .chain(std::iter::once(build.jobs_home.as_path()))
            .map(|path| fs::symlink_metadata(path).unwrap().ino())
            .collect()
    }
}
