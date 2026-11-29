//! Interactive choice of an AWS profile when none was given.

use std::collections::BTreeMap;
use std::env;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use dialoguer::Select;
use dialoguer::console::Term;
use dialoguer::theme::ColorfulTheme;

const DEFAULT_PROFILE: &str = "default";

/// A profile found in the shared AWS config or credentials file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub name: String,
    pub region: Option<String>,
}

/// Asks on the terminal which profile to use, when no profile was given
/// and the default credential chain would otherwise be ambiguous.
///
/// Returns `None`, without prompting, when the profile is already set
/// through `AWS_PROFILE`, when static credentials are in the environment,
/// when stdin or stderr is not a terminal (scheduled runs, pipes), or when
/// the shared files define nothing beyond the default profile.
///
/// # Errors
///
/// Fails when a shared file exists but cannot be read, or when the
/// terminal cannot be read from or written to.
pub fn prompt_if_unset() -> Result<Option<String>> {
    if env_is_set("AWS_PROFILE") || env_is_set("AWS_ACCESS_KEY_ID") {
        return Ok(None);
    }
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Ok(None);
    }
    let profiles = discover()?;
    if profiles.is_empty() || profiles.iter().all(|p| p.name == DEFAULT_PROFILE) {
        return Ok(None);
    }
    choose(&profiles)
}

/// Profiles from the shared config and credentials files, in
/// [`listing_order`].
///
/// # Errors
///
/// Fails when a shared file exists but cannot be read.
pub fn discover() -> Result<Vec<Profile>> {
    let mut found = BTreeMap::new();
    if let Some(path) = shared_file("AWS_CONFIG_FILE", "config") {
        merge(&mut found, parse(&read_optional(&path)?, FileKind::Config));
    }
    if let Some(path) = shared_file("AWS_SHARED_CREDENTIALS_FILE", "credentials") {
        merge(
            &mut found,
            parse(&read_optional(&path)?, FileKind::Credentials),
        );
    }
    let mut profiles: Vec<Profile> = found
        .into_iter()
        .map(|(name, region)| Profile { name, region })
        .collect();
    profiles.sort_by(|a, b| listing_order(&a.name).cmp(&listing_order(&b.name)));
    Ok(profiles)
}

/// The `awstate profiles` listing: one `name  region` line per profile
/// whose name starts with `prefix`, in [`listing_order`].
///
/// # Errors
///
/// Fails when a shared file exists but cannot be read.
pub fn list(prefix: Option<&str>) -> Result<String> {
    let profiles: Vec<Profile> = discover()?
        .into_iter()
        .filter(|p| prefix.is_none_or(|prefix| p.name.starts_with(prefix)))
        .collect();
    Ok(menu_rows(&profiles)
        .into_iter()
        .map(|row| row + "\n")
        .collect())
}

/// Whether `name` is defined in the shared config or credentials file.
///
/// # Errors
///
/// Fails when a shared file exists but cannot be read.
pub fn is_configured(name: &str) -> Result<bool> {
    Ok(discover()?.iter().any(|p| p.name == name))
}

/// Environment tier a profile name points at, most important first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Tier {
    Production,
    Staging,
    ControlPlane,
    Development,
    Other,
}

/// Classifies by whole name segments split on non-alphanumerics, so
/// `acme-prod-eu` is production but `product-api` is not.
fn tier(name: &str) -> Tier {
    let segments: Vec<String> = name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .map(str::to_ascii_lowercase)
        .collect();
    let has = |words: &[&str]| segments.iter().any(|s| words.contains(&s.as_str()));
    if has(&["prod", "production"]) {
        Tier::Production
    } else if has(&["stg", "staging"]) {
        Tier::Staging
    } else if has(&["controlplane", "backplane", "cp", "bp"]) {
        Tier::ControlPlane
    } else if has(&["dev", "qa"]) {
        Tier::Development
    } else {
        Tier::Other
    }
}

/// Sort key: profiles named `awstate*` first, then by [`Tier`], then by name.
fn listing_order(name: &str) -> (bool, Tier, &str) {
    let is_awstate = name.to_ascii_lowercase().starts_with("awstate");
    (!is_awstate, tier(name), name)
}

fn env_is_set(name: &str) -> bool {
    env::var_os(name).is_some_and(|v| !v.is_empty())
}

fn shared_file(override_var: &str, file_name: &str) -> Option<PathBuf> {
    env::var_os(override_var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::home_dir().map(|home| home.join(".aws").join(file_name)))
}

fn read_optional(path: &Path) -> Result<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileKind {
    Config,
    Credentials,
}

fn merge(into: &mut BTreeMap<String, Option<String>>, profiles: Vec<Profile>) {
    for profile in profiles {
        let region = into.entry(profile.name).or_default();
        if region.is_none() {
            *region = profile.region;
        }
    }
}

fn parse(text: &str, kind: FileKind) -> Vec<Profile> {
    let mut profiles: Vec<Profile> = Vec::new();
    let mut in_profile = false;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(header) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let name = profile_name(header.trim(), kind);
            in_profile = name.is_some();
            if let Some(name) = name {
                profiles.push(Profile {
                    name: name.to_owned(),
                    region: None,
                });
            }
            continue;
        }
        if !in_profile {
            continue;
        }
        if let Some((key, value)) = line.split_once('=')
            && key.trim() == "region"
            && let Some(current) = profiles.last_mut()
        {
            current.region = Some(value.trim().to_owned()).filter(|r| !r.is_empty());
        }
    }
    profiles
}

/// The profile a section header defines; `None` for sections such as
/// `[sso-session ...]` or `[services ...]` in the config file.
fn profile_name(header: &str, kind: FileKind) -> Option<&str> {
    let name = match kind {
        FileKind::Credentials => header,
        FileKind::Config if header == DEFAULT_PROFILE => header,
        FileKind::Config => header.strip_prefix("profile")?.trim_start(),
    };
    Some(name).filter(|n| !n.is_empty() && !n.contains(char::is_whitespace))
}

fn choose(profiles: &[Profile]) -> Result<Option<String>> {
    let term = Term::stderr();
    // Ctrl-C raises SIGINT rather than reaching dialoguer, which would leave
    // the cursor it hid hidden in the user's shell.
    ctrlc::set_handler(|| {
        let _ = Term::stderr().show_cursor();
        std::process::exit(130);
    })
    .context("installing Ctrl-C handler")?;
    let choice = Select::with_theme(&ColorfulTheme::default())
        .with_prompt(
            "No --profile given. Choose an AWS profile (\u{2191}/\u{2193}, Enter; Esc for the default credential chain)",
        )
        .items(menu_rows(profiles))
        .default(0)
        .interact_on_opt(&term);
    let choice = match choice {
        Ok(choice) => choice,
        Err(dialoguer::Error::IO(e)) => {
            // dialoguer hides the cursor and leaves it hidden when the read fails.
            let _ = term.show_cursor();
            if e.kind() == io::ErrorKind::Interrupted {
                std::process::exit(130);
            }
            return Err(e).context("reading profile choice");
        }
    };
    Ok(choice.map(|i| profiles[i].name.clone()))
}

fn menu_rows(profiles: &[Profile]) -> Vec<String> {
    let width = profiles.iter().map(|p| p.name.len()).max().unwrap_or(0);
    profiles
        .iter()
        .map(|p| {
            let region = p.region.as_deref().unwrap_or("");
            format!("{:<width$}  {region}", p.name)
                .trim_end()
                .to_owned()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(name: &str, region: Option<&str>) -> Profile {
        Profile {
            name: name.to_owned(),
            region: region.map(str::to_owned),
        }
    }

    #[test]
    fn parses_config_profiles_and_skips_other_sections() {
        let config = "\
[default]
region = eu-west-1

# comment
[profile prod]
sso_session = corp
region=us-east-1

[sso-session corp]
region = eu-central-1

[services local]
[profile   staging ]
output = json
";
        assert_eq!(
            parse(config, FileKind::Config),
            vec![
                profile("default", Some("eu-west-1")),
                profile("prod", Some("us-east-1")),
                profile("staging", None),
            ]
        );
    }

    #[test]
    fn parses_credentials_sections_as_profile_names() {
        let credentials = "\
[default]
aws_access_key_id = AKIA
[legacy]
aws_secret_access_key = x
";
        assert_eq!(
            parse(credentials, FileKind::Credentials),
            vec![profile("default", None), profile("legacy", None)]
        );
    }

    #[test]
    fn config_region_wins_over_missing_credentials_region() {
        let mut found = BTreeMap::new();
        merge(&mut found, vec![profile("prod", Some("eu-west-1"))]);
        merge(&mut found, vec![profile("prod", None), profile("ci", None)]);
        assert_eq!(found.get("prod"), Some(&Some("eu-west-1".to_owned())));
        assert_eq!(found.get("ci"), Some(&None));
    }

    #[test]
    fn orders_awstate_first_then_by_tier_then_name() {
        let mut names = vec![
            "default",
            "acme-dev",
            "product-api",
            "acme_qa",
            "acme-bp",
            "acme-controlplane",
            "acme-stg",
            "acme-staging",
            "acme-production",
            "acme-prod",
            "awstate-dev",
            "awstate-prod",
            "AWSTATE",
        ];
        names.sort_by_key(|n| listing_order(n));
        assert_eq!(
            names,
            [
                "awstate-prod",
                "awstate-dev",
                "AWSTATE",
                "acme-prod",
                "acme-production",
                "acme-staging",
                "acme-stg",
                "acme-bp",
                "acme-controlplane",
                "acme-dev",
                "acme_qa",
                "default",
                "product-api",
            ]
        );
    }

    #[test]
    fn menu_rows_align_regions() {
        let profiles = [
            profile("prod", Some("us-east-1")),
            profile("awstate-dev", None),
        ];
        assert_eq!(
            menu_rows(&profiles),
            ["prod         us-east-1", "awstate-dev"]
        );
    }
}
