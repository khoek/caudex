use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use semver::Version;

use crate::{Cancellation, process::CaptureOptions};

use super::validation::is_valid_identifier;

#[derive(Clone, Debug)]
pub struct UserProgramUpdateOptions {
    pub package: String,
    pub cargo_binary: String,
    pub version: String,
    pub registry: Option<String>,
    pub cargo_root: PathBuf,
    pub timeout: Duration,
}

impl Default for UserProgramUpdateOptions {
    fn default() -> Self {
        Self {
            package: String::new(),
            cargo_binary: String::new(),
            version: String::new(),
            registry: None,
            cargo_root: PathBuf::new(),
            timeout: Duration::from_secs(60 * 60),
        }
    }
}

impl UserProgramUpdateOptions {
    pub fn validate(self) -> Result<UserProgramUpdate> {
        if !is_valid_identifier(&self.package) {
            bail!("user-program Cargo package name is invalid");
        }
        if !is_valid_identifier(&self.cargo_binary) {
            bail!("user-program Cargo binary name is invalid");
        }
        let version = Version::parse(&self.version)
            .context("user-program release version is not semantic")?;
        if !version.pre.is_empty() || !version.build.is_empty() {
            bail!("user-program release must be stable and omit build metadata");
        }
        if let Some(registry) = &self.registry
            && !is_valid_identifier(registry)
        {
            bail!("user-program Cargo registry name is invalid");
        }
        if !self.cargo_root.is_absolute()
            || self.cargo_root == std::path::Path::new("/")
            || self.cargo_root.components().any(|component| {
                matches!(
                    component,
                    Component::ParentDir | Component::CurDir | Component::Prefix(_)
                )
            })
        {
            bail!("user-program Cargo root must be a normalized absolute path");
        }
        if !(Duration::from_secs(60)..=Duration::from_secs(24 * 60 * 60)).contains(&self.timeout) {
            bail!("user-program update timeout must be between one minute and one day");
        }
        Ok(UserProgramUpdate {
            package: self.package,
            cargo_binary: self.cargo_binary,
            version,
            registry: self.registry,
            cargo_root: self.cargo_root,
            timeout: self.timeout,
        })
    }
}

#[derive(Clone, Debug)]
pub struct UserProgramUpdate {
    package: String,
    cargo_binary: String,
    version: Version,
    registry: Option<String>,
    cargo_root: PathBuf,
    timeout: Duration,
}

impl UserProgramUpdate {
    pub fn is_current(&self) -> bool {
        let output = CaptureOptions {
            timeout: Duration::from_secs(10),
            max_output_bytes: 4096,
            ..Default::default()
        }
        .validate()
        .expect("valid version probe bounds")
        .run(
            Command::new(self.cargo_root.join("bin").join(&self.cargo_binary)).arg("--version"),
            None,
        );
        output.is_ok_and(|output| {
            output.status.success()
                && output.stdout.split_whitespace().last()
                    == Some(self.version.to_string().as_str())
        })
    }

    pub fn install(&self, cancellation: Cancellation) -> Result<()> {
        if rustix::process::geteuid().is_root() {
            bail!("a user-program update must not run as root");
        }
        let target = tempfile::Builder::new()
            .prefix("capulus-build-")
            .tempdir_in(&self.cargo_root)
            .context("failed to create temporary Cargo build directory")?;
        let result = self.install_in(target.path(), cancellation);
        let location = target.path().display().to_string();
        match (result, target.close()) {
            (result, Ok(())) => result,
            (Ok(()), Err(error)) => Err(error).with_context(|| {
                format!(
                    "user CLI was installed, but build output could not be removed from {location}"
                )
            }),
            (Err(error), Err(cleanup)) => Err(error.context(format!(
                "build output could not be removed from {location}: {cleanup}"
            ))),
        }
    }

    fn install_in(&self, target: &Path, cancellation: Cancellation) -> Result<()> {
        let output = CaptureOptions {
            timeout: self.timeout,
            cancellation,
            ..Default::default()
        }
        .validate()?
        .run_streaming(&mut self.command(target), None)
        .with_context(|| format!("failed to run Cargo while updating {}", self.cargo_binary))?;
        anyhow::ensure!(
            output.status.success(),
            "Cargo failed to install {} v{}: {}",
            self.cargo_binary,
            self.version,
            output.status
        );
        Ok(())
    }

    fn command(&self, target: &Path) -> Command {
        // The invoking user may have installed Cargo separately, e.g. through Homebrew.
        let mut command = Command::new("cargo");
        command
            .args(["install", "--locked", "--force", "--version"])
            .arg(self.version.to_string())
            .arg(&self.package)
            .args(["--bin", &self.cargo_binary])
            .arg("--root")
            .arg(&self.cargo_root)
            .arg("--target-dir")
            .arg(target)
            .env("CARGO_TARGET_DIR", target);
        if let Some(registry) = &self.registry {
            command.args(["--registry", registry]);
        }
        command
    }
}

pub fn current_user_cargo_root() -> Result<PathBuf> {
    if rustix::process::geteuid().is_root() {
        bail!("a user-program Cargo root cannot be resolved for root");
    }
    let home = dirs::home_dir().context("current user has no home directory")?;
    if !home.is_absolute() {
        bail!("current user home directory is not absolute");
    }
    Ok(home.join(".cargo"))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn user_build_output_is_removed_after_success_and_failure() {
        const FIXTURE: &str = "CAPULUS_TEST_INSTALL_ROOT";
        if let Some(root) = std::env::var_os(FIXTURE) {
            let update = UserProgramUpdateOptions {
                package: "aegis-tool".into(),
                cargo_binary: "aegis".into(),
                version: "1.2.3".into(),
                cargo_root: root.into(),
                ..UserProgramUpdateOptions::default()
            }
            .validate()
            .unwrap();
            assert_eq!(
                update.install(Cancellation::passive()).is_ok(),
                std::env::var("CAPULUS_TEST_INSTALL_STATUS").unwrap() == "0"
            );
            return;
        }
        for status in [0, 7] {
            let directory = tempfile::tempdir().unwrap();
            let bin = directory.path().join("toolchain");
            fs::create_dir(&bin).unwrap();
            let cargo = bin.join("cargo");
            fs::write(&cargo, format!(
                "#!/bin/sh\nmkdir -p \"$CARGO_TARGET_DIR/release\"\nprintf artifact > \"$CARGO_TARGET_DIR/release/output\"\nprintf '%s' \"$CARGO_TARGET_DIR\" > \"$(dirname \"$0\")/used-target\"\nexit {status}\n"
            )).unwrap();
            fs::set_permissions(&cargo, fs::Permissions::from_mode(0o755)).unwrap();
            let paths = std::env::join_paths(
                std::iter::once(bin.clone())
                    .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
            )
            .unwrap();
            let output = CaptureOptions::default()
                .validate()
                .unwrap()
                .run(
                    Command::new(std::env::current_exe().unwrap())
                        .args(["--exact", std::thread::current().name().unwrap()])
                        .env("PATH", paths)
                        .env(FIXTURE, directory.path())
                        .env("CAPULUS_TEST_INSTALL_STATUS", status.to_string()),
                    None,
                )
                .unwrap();
            assert!(
                output.status.success(),
                "{} {}",
                output.stdout,
                output.stderr
            );
            let target = fs::read_to_string(bin.join("used-target")).unwrap();
            assert!(!Path::new(&target).exists());
            assert!(cargo.exists());
        }
    }

    #[test]
    fn update_command_installs_one_exact_binary() {
        let update = UserProgramUpdateOptions {
            package: "aegis-tool".to_string(),
            cargo_binary: "aegis".to_string(),
            version: "1.2.3".to_string(),
            registry: Some("hoek-deus".to_string()),
            cargo_root: PathBuf::from("/home/example/.cargo"),
            ..UserProgramUpdateOptions::default()
        }
        .validate()
        .unwrap();
        let command = update.command(Path::new("/home/example/.cargo/capulus-build-example"));
        assert_eq!(command.get_program(), "cargo");
        let arguments = command
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            arguments,
            [
                "install",
                "--locked",
                "--force",
                "--version",
                "1.2.3",
                "aegis-tool",
                "--bin",
                "aegis",
                "--root",
                "/home/example/.cargo",
                "--target-dir",
                "/home/example/.cargo/capulus-build-example",
                "--registry",
                "hoek-deus",
            ]
        );
    }

    #[test]
    fn current_version_is_read_from_the_declared_user_installation() {
        let directory = tempfile::tempdir().unwrap();
        let binary_directory = directory.path().join("bin");
        fs::create_dir(&binary_directory).unwrap();
        let binary = binary_directory.join("aegis");
        fs::write(&binary, "#!/bin/sh\nprintf 'aegis 1.2.3\\n'\n").unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        let update = UserProgramUpdateOptions {
            package: "aegis-tool".to_string(),
            cargo_binary: "aegis".to_string(),
            version: "1.2.3".to_string(),
            cargo_root: directory.path().to_path_buf(),
            ..UserProgramUpdateOptions::default()
        }
        .validate()
        .unwrap();

        assert!(update.is_current());
    }
}
