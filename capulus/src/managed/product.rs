use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use semver::Version;
use serde::{Deserialize, Serialize};

use super::validation::is_valid_identifier;

const INSTALLATION_SCHEMA_MAJOR: u16 = 2;
const MINIMUM_BUILD_TIMEOUT: Duration = Duration::from_secs(60);
const MAXIMUM_BUILD_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
const REDEPLOY_FIXED_BUDGET: Duration = Duration::from_secs(35 * 60);
#[cfg(target_os = "linux")]
const MINIMUM_TASKS: u64 = 16;
#[cfg(target_os = "linux")]
const MAXIMUM_TASKS: u64 = 32_768;

#[derive(Clone, Debug)]
pub struct ManagedProductOptions {
    pub product: String,
    pub package: String,
    pub version: Version,
    pub program: ManagedProgramOptions,
    pub service: AgentServiceOptions,
    pub application_socket: SocketOptions,
    pub management_socket: SocketOptions,
    pub redeploy: ManagedRedeployOptions,
}

impl ManagedProductOptions {
    pub fn validate(self) -> Result<ManagedProduct, ProductValidationError> {
        validate_identifier("product", &self.product)?;
        validate_identifier("package", &self.package)?;
        let program = self.program.validate()?;
        if !(MINIMUM_BUILD_TIMEOUT..=MAXIMUM_BUILD_TIMEOUT).contains(&self.redeploy.build_timeout) {
            return Err(ProductValidationError::BuildTimeout);
        }
        #[cfg(target_os = "linux")]
        if !(MINIMUM_TASKS..=MAXIMUM_TASKS).contains(&self.redeploy.maximum_tasks) {
            return Err(ProductValidationError::MaximumTasks);
        }
        let runtime_max = self
            .redeploy
            .build_timeout
            .checked_add(REDEPLOY_FIXED_BUDGET)
            .ok_or(ProductValidationError::RedeployRuntime)?;
        validate_service(&self.product, &self.service)?;
        #[cfg(target_os = "macos")]
        if matches!(self.service.hardening, ServiceHardening::Strict { .. }) {
            return Err(ProductValidationError::UnsupportedServiceHardening);
        }
        validate_socket(&self.product, "application", &self.application_socket)?;
        validate_socket(&self.product, "capulus", &self.management_socket)?;
        match (
            self.management_socket.mode,
            self.management_socket.group.as_deref(),
        ) {
            (0o600, None) | (0o660, Some(_)) => {}
            _ => return Err(ProductValidationError::ManagementSocketAccess),
        }
        if self.application_socket.path == self.management_socket.path {
            return Err(ProductValidationError::DuplicateSocketPath);
        }
        Ok(ManagedProduct {
            product: self.product,
            package: self.package,
            version: self.version,
            program,
            service: self.service,
            application_socket: self.application_socket,
            management_socket: self.management_socket,
            redeploy: self.redeploy,
            redeploy_runtime_max: runtime_max,
        })
    }
}

#[derive(Clone, Debug)]
pub struct ManagedRedeployOptions {
    pub build_timeout: Duration,
    #[cfg(target_os = "linux")]
    pub maximum_tasks: u64,
}

impl Default for ManagedRedeployOptions {
    fn default() -> Self {
        Self {
            build_timeout: Duration::from_secs(30 * 60),
            #[cfg(target_os = "linux")]
            maximum_tasks: 4096,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ManagedProgramOptions {
    pub cargo_binary: String,
    pub installed_path: PathBuf,
    pub command_prefix: Vec<String>,
}

impl ManagedProgramOptions {
    fn validate(self) -> Result<ManagedProgram, ProductValidationError> {
        validate_identifier("Cargo binary", &self.cargo_binary)?;
        validate_absolute_path(&self.installed_path)?;
        if self.installed_path.parent() != Some(Path::new(super::layout::PROGRAM_DIRECTORY)) {
            return Err(ProductValidationError::BinaryDestination(
                self.installed_path,
            ));
        }
        if self
            .installed_path
            .file_name()
            .and_then(|name| name.to_str())
            != Some(self.cargo_binary.as_str())
        {
            return Err(ProductValidationError::BinaryNameMismatch {
                cargo_name: self.cargo_binary,
                destination: self.installed_path,
            });
        }
        if self.command_prefix.is_empty() {
            return Err(ProductValidationError::MissingCommandPrefix);
        }
        for command in &self.command_prefix {
            validate_identifier("managed command prefix", command)?;
        }
        Ok(ManagedProgram {
            cargo_binary: self.cargo_binary,
            installed_path: self.installed_path,
            command_prefix: self.command_prefix,
        })
    }
}

#[derive(Clone, Debug)]
pub struct ManagedProgram {
    cargo_binary: String,
    installed_path: PathBuf,
    command_prefix: Vec<String>,
}

impl ManagedProgram {
    pub fn cargo_binary(&self) -> &str {
        &self.cargo_binary
    }

    pub fn installed_path(&self) -> &Path {
        &self.installed_path
    }

    pub fn command_prefix(&self) -> &[String] {
        &self.command_prefix
    }

    pub fn trusted_installed_path(&self) -> Result<&Path> {
        Self::trusted_executable(&self.installed_path)
    }

    pub(super) fn trusted_executable(executable: &Path) -> Result<&Path> {
        validate_absolute_path(executable)?;
        anyhow::ensure!(executable.file_name().is_some(), "missing executable name");
        for path in executable
            .parent()
            .expect("validated program parent")
            .ancestors()
        {
            let metadata = fs::symlink_metadata(path).with_context(|| {
                format!(
                    "failed to inspect managed-program directory {}",
                    path.display()
                )
            })?;
            if !metadata.file_type().is_dir()
                || metadata.uid() != 0
                || metadata.permissions().mode() & 0o022 != 0
            {
                bail!(
                    "managed-program directory must be a root-owned, non-writable real directory: {}",
                    path.display()
                );
            }
        }
        let metadata = fs::symlink_metadata(executable).with_context(|| {
            format!(
                "managed program is not installed at {}",
                executable.display()
            )
        })?;
        if !metadata.file_type().is_file()
            || metadata.uid() != 0
            || metadata.gid() != 0
            || metadata.permissions().mode() & 0o7777 != 0o755
        {
            bail!(
                "managed program must be a root-owned, mode-0755 regular file: {}",
                executable.display()
            );
        }
        Ok(executable)
    }
}

#[derive(Clone, Debug)]
pub struct AgentServiceOptions {
    pub description: String,
    pub command: Vec<String>,
    pub restart_delay: Duration,
    #[cfg(target_os = "linux")]
    pub network_required: bool,
    pub state_directory_mode: u32,
    pub hardening: ServiceHardening,
}

#[derive(Clone, Debug)]
pub enum ServiceHardening {
    Strict {
        read_write_paths: Vec<PathBuf>,
        device_allow: Vec<PathBuf>,
    },
    SystemNetworkController,
}

#[derive(Clone, Debug)]
pub struct SocketOptions {
    pub path: PathBuf,
    pub mode: u32,
    pub group: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ManagedProduct {
    product: String,
    package: String,
    version: Version,
    program: ManagedProgram,
    service: AgentServiceOptions,
    application_socket: SocketOptions,
    management_socket: SocketOptions,
    redeploy: ManagedRedeployOptions,
    redeploy_runtime_max: Duration,
}

impl ManagedProduct {
    pub fn name(&self) -> &str {
        &self.product
    }

    pub fn package(&self) -> &str {
        &self.package
    }

    pub fn version(&self) -> &Version {
        &self.version
    }

    pub fn program(&self) -> &ManagedProgram {
        &self.program
    }

    pub fn build_timeout(&self) -> Duration {
        self.redeploy.build_timeout
    }

    #[cfg(target_os = "linux")]
    pub fn maximum_tasks(&self) -> u64 {
        self.redeploy.maximum_tasks
    }

    pub fn redeploy_runtime_max(&self) -> Duration {
        self.redeploy_runtime_max
    }

    pub fn application_socket_path(&self) -> &Path {
        &self.application_socket.path
    }

    pub fn management_socket_path(&self) -> &Path {
        &self.management_socket.path
    }

    pub fn management_operator_group(&self) -> Option<&str> {
        self.management_socket.group.as_deref()
    }

    pub fn service_name(&self) -> String {
        super::layout::service_name(&self.product)
    }

    pub fn application_socket_name(&self) -> String {
        format!("{}-agent.socket", self.product)
    }

    pub fn management_socket_name(&self) -> String {
        format!("{}-capulus.socket", self.product)
    }

    pub fn installation_manifest(&self) -> InstallationManifest {
        #[cfg(target_os = "macos")]
        {
            self.launchd_manifest()
        }
        #[cfg(target_os = "linux")]
        {
            self.systemd_manifest()
        }
    }

    #[cfg(target_os = "linux")]
    fn systemd_manifest(&self) -> InstallationManifest {
        let service_name = self.service_name();
        let application_socket_name = self.application_socket_name();
        let management_socket_name = self.management_socket_name();
        let files = vec![
            ManagedFile::Binary {
                source_name: self.program.cargo_binary.clone(),
                destination: self.program.installed_path.clone(),
                mode: 0o755,
            },
            ManagedFile::Text {
                destination: system_unit_path(&service_name),
                contents: self.service_unit_contents(),
                mode: 0o644,
            },
            ManagedFile::Text {
                destination: system_unit_path(&management_socket_name),
                contents: self.socket_unit_contents("capulus", &self.management_socket),
                mode: 0o644,
            },
            ManagedFile::Text {
                destination: system_unit_path(&application_socket_name),
                contents: self.socket_unit_contents("application", &self.application_socket),
                mode: 0o644,
            },
        ];
        InstallationManifest {
            schema_major: INSTALLATION_SCHEMA_MAJOR,
            product: self.product.clone(),
            package: self.package.clone(),
            version: self.version.clone(),
            files,
            enable_units: vec![
                application_socket_name,
                management_socket_name,
                service_name,
            ],
        }
    }

    #[cfg(target_os = "macos")]
    fn launchd_manifest(&self) -> InstallationManifest {
        use super::service::{plist_prefix, xml_string};
        let service = self.service_name();
        let arguments = std::iter::once(self.program.installed_path.display().to_string())
            .chain(self.program.command_prefix.iter().cloned())
            .chain(self.service.command.iter().cloned())
            .collect::<Vec<_>>();
        let mut contents = plist_prefix(service.trim_end_matches(".plist"), &arguments);
        contents.push_str(&format!(
            "<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>\
             <key>ThrottleInterval</key><integer>{}</integer>\
             <key>ExitTimeOut</key><integer>30</integer>\
             <key>ProcessType</key><string>Interactive</string>\
             <key>StandardOutPath</key>{}<key>StandardErrorPath</key>{}\
             <key>Sockets</key><dict>",
            self.service.restart_delay.as_secs(),
            xml_string(&format!("/private/var/log/{}-agent.log", self.product)),
            xml_string(&format!("/private/var/log/{}-agent.log", self.product)),
        ));
        for (name, socket) in [
            ("application", &self.application_socket),
            ("capulus", &self.management_socket),
        ] {
            // Access is widened only after the agent verifies ownership and applies the declared group.
            contents.push_str(&format!(
                "<key>{name}</key><dict><key>SockPathName</key>{}\
                 <key>SockType</key><string>stream</string><key>SockPathMode</key><integer>384</integer></dict>",
                xml_string(&socket.path.display().to_string()),
            ));
        }
        contents.push_str("</dict></dict></plist>\n");
        InstallationManifest {
            schema_major: INSTALLATION_SCHEMA_MAJOR,
            product: self.product.clone(),
            package: self.package.clone(),
            version: self.version.clone(),
            files: vec![
                ManagedFile::Binary {
                    source_name: self.program.cargo_binary.clone(),
                    destination: self.program.installed_path.clone(),
                    mode: 0o755,
                },
                ManagedFile::Text {
                    destination: system_unit_path(&service),
                    contents,
                    mode: 0o644,
                },
            ],
            enable_units: vec![service],
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn configure_native_runtime(&self) -> Result<()> {
        super::account::prepare_state_parent()?;
        super::account::ensure_root_directory(
            &Path::new("/private/var/lib").join(&self.product),
            self.service.state_directory_mode,
        )?;
        use std::os::unix::fs::FileTypeExt;
        for socket in [&self.application_socket, &self.management_socket] {
            let metadata = fs::symlink_metadata(&socket.path)?;
            anyhow::ensure!(
                metadata.file_type().is_socket() && metadata.uid() == 0,
                "launchd socket is not owned by root: {}",
                socket.path.display()
            );
            let gid = match &socket.group {
                Some(name) => super::account::unix_group_gid(name)?
                    .ok_or_else(|| anyhow::anyhow!("group {name} is missing"))?,
                None => 0,
            };
            std::os::unix::fs::chown(&socket.path, Some(0), Some(gid))?;
            fs::set_permissions(&socket.path, fs::Permissions::from_mode(socket.mode))?;
        }
        Ok(())
    }

    pub(crate) fn validate_release_manifest(
        &self,
        manifest: &InstallationManifest,
        expected_version: &Version,
    ) -> Result<(), ProductValidationError> {
        manifest.validate(self.name())?;
        if manifest.package != self.package {
            return Err(ProductValidationError::ManifestPackage {
                actual: manifest.package.clone(),
                expected: self.package.clone(),
            });
        }
        if &manifest.version != expected_version {
            return Err(ProductValidationError::ManifestVersion {
                actual: manifest.version.clone(),
                expected: expected_version.clone(),
            });
        }

        let expected_binary = (
            self.program.cargo_binary.clone(),
            self.program.installed_path.clone(),
            0o755,
        );
        let actual_binaries = manifest
            .files
            .iter()
            .filter_map(|file| match file {
                ManagedFile::Binary {
                    source_name,
                    destination,
                    mode,
                } => Some((source_name.clone(), destination.clone(), *mode)),
                ManagedFile::Text { .. } => None,
            })
            .collect::<Vec<_>>();
        if actual_binaries.as_slice() != [expected_binary] {
            return Err(ProductValidationError::ManifestBinary);
        }

        let expected_units = self
            .installation_manifest()
            .enable_units
            .into_iter()
            .collect::<BTreeSet<_>>();
        let present_units = manifest
            .files
            .iter()
            .filter_map(|file| match file {
                ManagedFile::Text { destination, .. } => destination
                    .file_name()
                    .and_then(|name| name.to_str())
                    .map(str::to_owned),
                ManagedFile::Binary { .. } => None,
            })
            .collect::<BTreeSet<_>>();
        if present_units != expected_units {
            return Err(ProductValidationError::MissingRequiredUnit);
        }
        if manifest
            .enable_units
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            != present_units
            || manifest.enable_units.len() != present_units.len()
        {
            return Err(ProductValidationError::UnitEnablement);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn service_unit_contents(&self) -> String {
        let management_socket = self.management_socket_name();
        let application_socket = self.application_socket_name();
        let socket_dependencies = format!(
            "Requires={application_socket} {management_socket}\n\
             After={application_socket} {management_socket}\n"
        );
        let network = if self.service.network_required {
            "After=network-online.target\nWants=network-online.target\n"
        } else {
            ""
        };
        let hardening = match &self.service.hardening {
            ServiceHardening::Strict {
                read_write_paths,
                device_allow,
            } => {
                let mut read_write_paths = read_write_paths.clone();
                let capulus_state = PathBuf::from("/var/lib/capulus");
                if !read_write_paths.contains(&capulus_state) {
                    read_write_paths.push(capulus_state);
                }
                let read_write_paths = render_path_list("ReadWritePaths", &read_write_paths);
                let device_allow = device_allow
                    .iter()
                    .map(|path| format!("DeviceAllow={} rw\n", quote_systemd_path(path)))
                    .collect::<String>();
                format!(
                    "NoNewPrivileges=yes\n\
                     PrivateTmp=yes\n\
                     ProtectClock=yes\n\
                     ProtectControlGroups=yes\n\
                     ProtectHome=read-only\n\
                     ProtectKernelLogs=yes\n\
                     ProtectKernelModules=yes\n\
                     ProtectKernelTunables=yes\n\
                     ProtectSystem=strict\n\
                     DevicePolicy=closed\n\
                     RestrictRealtime=yes\n\
                     RestrictSUIDSGID=yes\n\
                     LockPersonality=yes\n\
                     MemoryDenyWriteExecute=yes\n\
                     LimitCORE=0\n\
                     LimitMEMLOCK=65536\n\
                     {read_write_paths}{device_allow}"
                )
            }
            ServiceHardening::SystemNetworkController => concat!(
                "PrivateTmp=yes\n",
                "ProtectClock=yes\n",
                "ProtectHome=read-only\n",
                "ProtectKernelLogs=yes\n",
                "ProtectKernelModules=yes\n",
                "RestrictRealtime=yes\n",
                "LockPersonality=yes\n",
            )
            .to_string(),
        };
        let arguments = self
            .program
            .command_prefix
            .iter()
            .chain(&self.service.command)
            .map(|argument| format!(" {}", quote_systemd_word(argument)))
            .collect::<String>();
        format!(
            "[Unit]\n\
             Description={}\n\
             {socket_dependencies}\
             {network}\
             StartLimitIntervalSec=0\n\
             \n\
             [Service]\n\
             Type=exec\n\
             Slice={}.slice\n\
             User=root\n\
             Group=root\n\
             UMask=0077\n\
             ExecStart={}{}\n\
             Restart=always\n\
             RestartSec={}s\n\
             RuntimeDirectory={} capulus\n\
             RuntimeDirectoryMode=0711\n\
             RuntimeDirectoryPreserve=yes\n\
             StateDirectory={}\n\
             StateDirectoryMode={:04o}\n\
             {hardening}\
             \n\
             [Install]\n\
            WantedBy=multi-user.target\n",
            self.service.description,
            self.product,
            quote_systemd_path(&self.program.installed_path),
            arguments,
            self.service.restart_delay.as_secs(),
            self.product,
            self.product,
            self.service.state_directory_mode,
        )
    }

    #[cfg(target_os = "linux")]
    fn socket_unit_contents(&self, descriptor_name: &str, options: &SocketOptions) -> String {
        let group = options
            .group
            .as_ref()
            .map(|group| format!("SocketGroup={group}\n"))
            .unwrap_or_default();
        format!(
            "[Unit]\n\
             Description={} {descriptor_name} socket\n\
             \n\
             [Socket]\n\
             ListenStream={}\n\
             FileDescriptorName={descriptor_name}\n\
             Service={}\n\
             Accept=no\n\
             SocketMode={:04o}\n\
             {group}\
             DirectoryMode=0755\n\
             RemoveOnStop=yes\n\
             \n\
             [Install]\n\
             WantedBy=sockets.target\n",
            self.product,
            options.path.display(),
            self.service_name(),
            options.mode,
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationManifest {
    pub schema_major: u16,
    pub product: String,
    pub package: String,
    pub version: Version,
    pub files: Vec<ManagedFile>,
    pub enable_units: Vec<String>,
}

impl InstallationManifest {
    pub fn validate(&self, expected_product: &str) -> Result<(), ProductValidationError> {
        if self.schema_major != INSTALLATION_SCHEMA_MAJOR {
            return Err(ProductValidationError::InstallationSchema(
                self.schema_major,
            ));
        }
        if self.product != expected_product {
            return Err(ProductValidationError::ManifestProduct {
                actual: self.product.clone(),
                expected: expected_product.to_string(),
            });
        }
        validate_identifier("manifest product", &self.product)?;
        validate_identifier("manifest package", &self.package)?;
        let unit_prefix = format!("{}-", self.product);
        let mut destinations = BTreeSet::new();
        let mut binary_count = 0;
        for file in &self.files {
            let (destination, mode) = match file {
                ManagedFile::Binary {
                    source_name,
                    destination,
                    mode,
                } => {
                    binary_count += 1;
                    validate_identifier("manifest binary", source_name)?;
                    if destination.parent() != Some(Path::new(super::layout::PROGRAM_DIRECTORY))
                        || destination.file_name().and_then(|name| name.to_str())
                            != Some(source_name)
                    {
                        return Err(ProductValidationError::BinaryDestination(
                            destination.clone(),
                        ));
                    }
                    (destination, *mode)
                }
                ManagedFile::Text {
                    destination,
                    contents,
                    mode,
                } => {
                    let Some(name) = destination.file_name().and_then(|name| name.to_str()) else {
                        return Err(ProductValidationError::UnitDestination(destination.clone()));
                    };
                    if destination.parent() != Some(Path::new(super::layout::UNIT_DIRECTORY))
                        || !name.starts_with(&unit_prefix)
                        || !super::layout::valid_unit_name(name)
                    {
                        return Err(ProductValidationError::UnitDestination(destination.clone()));
                    }
                    if contents.len() > 128 * 1024 || contents.contains('\0') {
                        return Err(ProductValidationError::UnitContents(name.to_string()));
                    }
                    (destination, *mode)
                }
            };
            validate_absolute_path(destination)?;
            if !matches!(mode, 0o644 | 0o755) {
                return Err(ProductValidationError::FileMode(mode));
            }
            if !destinations.insert(destination.clone()) {
                return Err(ProductValidationError::DuplicateDestination(
                    destination.clone(),
                ));
            }
        }
        if binary_count != 1 {
            return Err(ProductValidationError::ManifestBinaryCount(binary_count));
        }
        for unit in &self.enable_units {
            if !unit.starts_with(&unit_prefix) || !super::layout::valid_unit_name(unit) {
                return Err(ProductValidationError::UnitName(unit.clone()));
            }
            if !destinations.contains(&system_unit_path(unit)) {
                return Err(ProductValidationError::MissingUnitFile(unit.clone()));
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    pub fn from_json(value: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(value)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "kind", deny_unknown_fields)]
pub enum ManagedFile {
    Binary {
        source_name: String,
        destination: PathBuf,
        mode: u32,
    },
    Text {
        destination: PathBuf,
        contents: String,
        mode: u32,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum ProductValidationError {
    #[error("strict filesystem/device service hardening is unavailable with launchd")]
    UnsupportedServiceHardening,

    #[error("{field} must be a lowercase ASCII identifier: {value:?}")]
    Identifier { field: &'static str, value: String },
    #[error("managed program command prefix must contain at least one subcommand")]
    MissingCommandPrefix,
    #[error("managed build timeout must be at least 60 seconds")]
    BuildTimeout,
    #[error("managed redeploy task limit must be between 16 and 32768")]
    MaximumTasks,
    #[error("managed redeploy runtime limit cannot be represented")]
    RedeployRuntime,
    #[error(
        "managed binary destination must be directly beneath {directory}: {0}",
        directory = super::layout::PROGRAM_DIRECTORY
    )]
    BinaryDestination(PathBuf),
    #[error("Cargo binary {cargo_name:?} does not match destination {destination}")]
    BinaryNameMismatch {
        cargo_name: String,
        destination: PathBuf,
    },
    #[error("managed product contains duplicate destination {0}")]
    DuplicateDestination(PathBuf),
    #[error("agent service description or argument contains forbidden control/specifier bytes")]
    UnsafeServiceText,
    #[error("agent restart delay must be between one second and one hour")]
    RestartDelay,
    #[error("agent state-directory mode must grant owner rwx and no permissions outside 0777")]
    StateDirectoryMode,
    #[error("managed path must be absolute, normalized, and contain no parent traversal: {0}")]
    UnsafePath(PathBuf),
    #[error("strict hardening path does not exist beneath an allowed system root: {0}")]
    HardeningPath(PathBuf),
    #[error("socket path must be {expected}, not {actual}")]
    SocketPath { expected: PathBuf, actual: PathBuf },
    #[error("socket mode must grant no permissions outside 0777")]
    SocketMode,
    #[error("management socket must be root-only 0600 or operator-group 0660")]
    ManagementSocketAccess,
    #[error("application and Capulus sockets must have distinct paths")]
    DuplicateSocketPath,
    #[error("installation manifest schema v{0} is unsupported")]
    InstallationSchema(u16),
    #[error("installation manifest is for {actual:?}, expected {expected:?}")]
    ManifestProduct { actual: String, expected: String },
    #[error("installation manifest package is {actual:?}, expected {expected:?}")]
    ManifestPackage { actual: String, expected: String },
    #[error("installation manifest version is {actual}, expected {expected}")]
    ManifestVersion { actual: Version, expected: Version },
    #[error("installation manifest does not contain the declared managed program")]
    ManifestBinary,
    #[error("installation manifest must contain exactly one managed program, found {0}")]
    ManifestBinaryCount(usize),
    #[error("installation manifest must contain exactly the declared native service files")]
    MissingRequiredUnit,
    #[error("installation manifest unit files and enabled units differ")]
    UnitEnablement,
    #[error("managed unit destination is outside the product namespace: {0}")]
    UnitDestination(PathBuf),
    #[error("managed unit {0:?} has invalid or oversized contents")]
    UnitContents(String),
    #[error("managed file mode {0:o} is not permitted")]
    FileMode(u32),
    #[error("managed unit name is outside the product namespace: {0:?}")]
    UnitName(String),
    #[error("enabled unit has no corresponding managed file: {0:?}")]
    MissingUnitFile(String),
}

fn validate_identifier(field: &'static str, value: &str) -> Result<(), ProductValidationError> {
    if !is_valid_identifier(value) {
        return Err(ProductValidationError::Identifier {
            field,
            value: value.to_string(),
        });
    }
    Ok(())
}

fn validate_service(
    product: &str,
    service: &AgentServiceOptions,
) -> Result<(), ProductValidationError> {
    if service.description.is_empty()
        || unsafe_unit_text(&service.description)
        || service.command.is_empty()
        || service
            .command
            .iter()
            .any(|argument| unsafe_unit_text(argument))
    {
        return Err(ProductValidationError::UnsafeServiceText);
    }
    if !(Duration::from_secs(1)..=Duration::from_secs(60 * 60)).contains(&service.restart_delay) {
        return Err(ProductValidationError::RestartDelay);
    }
    if service.restart_delay.subsec_nanos() != 0 {
        return Err(ProductValidationError::RestartDelay);
    }
    if service.state_directory_mode > 0o777 || service.state_directory_mode & 0o700 != 0o700 {
        return Err(ProductValidationError::StateDirectoryMode);
    }
    if let ServiceHardening::Strict {
        read_write_paths,
        device_allow,
    } = &service.hardening
    {
        for path in read_write_paths.iter().chain(device_allow) {
            validate_absolute_path(path)?;
            validate_systemd_path(path)?;
            if !path.starts_with(format!("/var/lib/{product}"))
                && !path.starts_with(format!("/run/{product}"))
                && !path.starts_with("/dev/")
            {
                return Err(ProductValidationError::HardeningPath(path.clone()));
            }
        }
    }
    Ok(())
}

fn validate_socket(
    product: &str,
    descriptor: &str,
    socket: &SocketOptions,
) -> Result<(), ProductValidationError> {
    validate_absolute_path(&socket.path)?;
    let filename = if descriptor == "application" {
        "agent.sock"
    } else {
        "capulus.sock"
    };
    #[cfg(target_os = "linux")]
    let expected = Path::new(super::layout::RUNTIME_DIRECTORY)
        .join(product)
        .join(filename);
    #[cfg(target_os = "macos")]
    let expected =
        Path::new(super::layout::RUNTIME_DIRECTORY).join(format!("{product}-{filename}"));
    if socket.path != expected {
        return Err(ProductValidationError::SocketPath {
            expected,
            actual: socket.path.clone(),
        });
    }
    if socket.mode > 0o777 {
        return Err(ProductValidationError::SocketMode);
    }
    if let Some(group) = &socket.group {
        validate_identifier("socket group", group)?;
    }
    Ok(())
}

fn validate_absolute_path(path: &Path) -> Result<(), ProductValidationError> {
    if !path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::CurDir | Component::Prefix(_)
            )
        })
    {
        return Err(ProductValidationError::UnsafePath(path.to_path_buf()));
    }
    Ok(())
}

fn unsafe_unit_text(value: &str) -> bool {
    value
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte == b'%')
}

#[cfg(target_os = "linux")]
fn quote_systemd_path(path: &Path) -> String {
    quote_systemd_word(path.to_str().expect("validated systemd path is UTF-8"))
}

fn validate_systemd_path(path: &Path) -> Result<(), ProductValidationError> {
    let Some(value) = path.to_str() else {
        return Err(ProductValidationError::UnsafePath(path.to_path_buf()));
    };
    if unsafe_unit_text(value) {
        return Err(ProductValidationError::UnsafePath(path.to_path_buf()));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn quote_systemd_word(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        match character {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            _ => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}

#[cfg(target_os = "linux")]
fn render_path_list(name: &str, paths: &[PathBuf]) -> String {
    if paths.is_empty() {
        String::new()
    } else {
        format!(
            "{name}={}\n",
            paths
                .iter()
                .map(|path| quote_systemd_path(path))
                .collect::<Vec<_>>()
                .join(" ")
        )
    }
}

fn system_unit_path(unit: &str) -> PathBuf {
    Path::new(super::layout::UNIT_DIRECTORY).join(unit)
}

#[test]
fn untrusted_recovery_executables_are_rejected() {
    let directory = tempfile::tempdir().unwrap();
    let worker = directory.path().join("worker");
    fs::write(&worker, b"test").unwrap();
    fs::set_permissions(&worker, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o777)).unwrap();
    assert!(ManagedProgram::trusted_executable(&worker).is_err());
    assert!(ManagedProgram::trusted_executable(Path::new("/")).is_err());
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn options() -> ManagedProductOptions {
        ManagedProductOptions {
            product: "auc".to_string(),
            package: "auc-tool".to_string(),
            version: Version::new(0, 1, 0),
            program: ManagedProgramOptions {
                cargo_binary: "auc".to_string(),
                installed_path: PathBuf::from("/usr/local/bin/auc"),
                command_prefix: vec!["agent".to_string()],
            },
            service: AgentServiceOptions {
                description: "auc virtual authenticator".to_string(),
                command: vec!["serve".to_string()],
                restart_delay: Duration::from_secs(5),
                network_required: false,
                state_directory_mode: 0o700,
                hardening: ServiceHardening::Strict {
                    read_write_paths: vec![PathBuf::from("/var/lib/auc")],
                    device_allow: vec![PathBuf::from("/dev/uhid")],
                },
            },
            application_socket: SocketOptions {
                path: PathBuf::from("/run/auc/agent.sock"),
                mode: 0o660,
                group: Some("auc".to_string()),
            },
            management_socket: SocketOptions {
                path: PathBuf::from("/run/auc/capulus.sock"),
                mode: 0o660,
                group: Some("auc".to_string()),
            },
            redeploy: ManagedRedeployOptions {
                build_timeout: Duration::from_secs(20 * 60),
                ..ManagedRedeployOptions::default()
            },
        }
    }

    #[test]
    fn validated_product_renders_two_named_sockets_and_service_dependencies() {
        let product = options().validate().unwrap();
        let manifest = product.installation_manifest();
        manifest.validate("auc").unwrap();
        let text = manifest
            .files
            .iter()
            .filter_map(|file| match file {
                ManagedFile::Text { contents, .. } => Some(contents.as_str()),
                ManagedFile::Binary { .. } => None,
            })
            .collect::<Vec<_>>()
            .join("\n");

        assert!(text.contains("FileDescriptorName=application"));
        assert!(text.contains("FileDescriptorName=capulus"));
        assert!(text.contains("ListenStream=/run/auc/agent.sock"));
        assert!(!text.contains("ListenStream=\""));
        assert!(text.contains("Requires=auc-agent.socket auc-capulus.socket"));
        assert!(text.contains("ProtectHome=read-only"));
        assert!(text.contains("RuntimeDirectory=auc capulus"));
        assert!(text.contains("RuntimeDirectoryMode=0711"));
        assert!(!text.contains("RuntimeDirectoryMode=0755"));
        assert!(text.contains("RuntimeDirectoryPreserve=yes"));
        assert!(text.contains("StateDirectory=auc\n"));
        assert!(text.contains("Slice=auc.slice\n"));
        assert!(text.contains("ReadWritePaths=\"/var/lib/auc\" \"/var/lib/capulus\""));
        assert!(text.contains("StateDirectoryMode=0700"));
        assert!(text.contains("DeviceAllow=\"/dev/uhid\" rw"));
    }

    #[test]
    fn release_manifest_requires_the_application_socket() {
        let product = options().validate().unwrap();
        let mut manifest = product.installation_manifest();
        manifest.files.retain(|file| {
            let destination = match file {
                ManagedFile::Text { destination, .. } | ManagedFile::Binary { destination, .. } => {
                    destination
                }
            };
            destination != Path::new("/etc/systemd/system/auc-agent.socket")
        });
        manifest
            .enable_units
            .retain(|unit| unit != "auc-agent.socket");

        assert!(matches!(
            product
                .validate_release_manifest(&manifest, product.version())
                .unwrap_err(),
            ProductValidationError::MissingRequiredUnit
        ));
    }

    #[test]
    fn manifest_rejects_cross_product_unit_paths() {
        let product = options().validate().unwrap();
        let mut manifest = product.installation_manifest();
        let ManagedFile::Text { destination, .. } = &mut manifest.files[2] else {
            panic!("expected unit file");
        };
        *destination = PathBuf::from("/etc/systemd/system/other.service");

        assert!(manifest.validate("auc").is_err());
    }

    #[test]
    fn redeploy_limits_and_whole_second_restart_delay_are_validated() {
        let mut invalid = options();
        invalid.redeploy.maximum_tasks = 0;
        assert!(matches!(
            invalid.validate(),
            Err(ProductValidationError::MaximumTasks)
        ));

        let mut invalid = options();
        invalid.service.restart_delay = Duration::from_millis(1500);
        assert!(matches!(
            invalid.validate(),
            Err(ProductValidationError::RestartDelay)
        ));

        let product = options().validate().unwrap();
        assert_eq!(
            product.redeploy_runtime_max(),
            product.build_timeout() + REDEPLOY_FIXED_BUDGET
        );
    }

    #[test]
    fn options_reject_parent_traversal_and_mismatched_binary_names() {
        let mut unsafe_options = options();
        unsafe_options.program.installed_path = PathBuf::from("/usr/local/bin/../bin/auc");
        assert!(unsafe_options.validate().is_err());

        let mut mismatch = options();
        mismatch.program.installed_path = PathBuf::from("/usr/local/bin/not-auc");
        assert!(mismatch.validate().is_err());

        let mut unsafe_state_mode = options();
        unsafe_state_mode.service.state_directory_mode = 0o1700;
        assert!(matches!(
            unsafe_state_mode.validate(),
            Err(ProductValidationError::StateDirectoryMode)
        ));
    }
}
