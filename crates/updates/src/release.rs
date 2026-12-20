//! What GitHub says about the latest release, and getting its disk image.

use std::{fs, io::Read, path::Path};

use serde::Deserialize;

use crate::{
    Config, Version,
    run::{at, output, text},
};

/// The latest release, as far as it matters here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Release {
    pub version: Version,
    /// Where its disk image is.
    pub image: String,
    /// In bytes.
    pub size: u64,
    /// The image's SHA-256 as GitHub has computed it, in lowercase hex.
    pub sha256: String,
}

#[derive(Deserialize)]
struct Answer {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    state: String,
    size: u64,
    digest: Option<String>,
    browser_download_url: String,
}

fn must(what: bool, otherwise: impl Into<String>) -> Result<(), String> {
    if what { Ok(()) } else { Err(otherwise.into()) }
}

impl Release {
    /// Reads GitHub's answer about a release. Refuses anything that is not exactly what a release of Taillight is: a tag
    /// like `v1.2.3` with one disk image like `Taillight-1.2.3-456.dmg`.
    pub fn parse(json: &[u8], config: &Config) -> Result<Self, String> {
        let answer: Answer =
            serde_json::from_slice(json).map_err(|e| format!("GitHub's answer: {e}"))?;
        must(
            !answer.draft && !answer.prerelease,
            "not a published release",
        )?;
        let tag = &answer.tag_name;
        let wrong_tag = || format!("the tag {tag} is not a version");
        let short = tag.strip_prefix('v').ok_or_else(wrong_tag)?;
        let start = format!("{}-{short}-", config.name);
        let images: Vec<_> = (answer.assets.iter())
            .filter_map(|asset| {
                let build = asset.name.strip_prefix(&start)?.strip_suffix(".dmg")?;
                Some((asset, build))
            })
            .collect();
        let [(asset, build)] = images[..] else {
            return Err(format!(
                "the release has {} disk images {start}BUILD.dmg",
                images.len()
            ));
        };
        let version = Version::new(short, build)?;
        let name = config.image(version);
        must(
            asset.state == "uploaded",
            format!("{name} is not uploaded completely"),
        )?;
        let address = format!("{}v{short}/{name}", config.downloads);
        must(
            asset.browser_download_url == address,
            format!("{name} is somewhere else: {}", asset.browser_download_url),
        )?;
        let sha256 = asset
            .digest
            .as_deref()
            .and_then(|digest| digest.strip_prefix("sha256:"))
            .filter(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| format!("GitHub gives no SHA-256 for {name}"))?;
        must(
            asset.size <= config.max_bytes(),
            format!("{name} is larger than {} MB", config.max_megabytes),
        )?;
        Ok(Self {
            version,
            image: address,
            size: asset.size,
            sha256: sha256.to_lowercase(),
        })
    }
}

/// HTTPS only, also after a redirect, and not forever. A file on this Mac too, which only a trial names: it is the way
/// to try the whole update without a server, since nothing may listen on this Mac.
fn curl(config: &Config, running: Version, more: &[&str]) -> Result<String, String> {
    let agent = format!("User-Agent: {}/{}", config.name, running.short());
    let mut arguments = vec![
        "--silent",
        "--show-error",
        "--location",
        // Brackets and braces in an address are only characters.
        "--globoff",
        "--proto",
        "=https,file",
        "--proto-redir",
        "=https",
        "--max-time",
        "300",
        "--header",
        &agent,
    ];
    arguments.extend(more);
    output("/usr/bin/curl", &arguments)
}

/// The latest release. `None` if GitHub shows none, which it also says of a private repository.
pub(crate) fn latest(config: &Config, running: Version) -> Result<Option<Release>, String> {
    let answer = curl(
        config,
        running,
        &[
            "--header",
            "Accept: application/vnd.github+json",
            "--write-out",
            "\n%{http_code}",
            "--url",
            &config.latest,
        ],
    )?;
    let (body, code) = answer.rsplit_once('\n').ok_or("curl wrote no status")?;
    match code {
        "200" => Release::parse(body.as_bytes(), config).map(Some),
        // A file has no status.
        "000" if config.latest.starts_with("file://") => {
            Release::parse(body.as_bytes(), config).map(Some)
        }
        "404" => Ok(None),
        _ => Err(format!("GitHub answered {code}")),
    }
}

/// Downloads the release's disk image to `file`, and checks its size and SHA-256.
pub(crate) fn download(
    config: &Config,
    running: Version,
    release: &Release,
    file: &Path,
) -> Result<(), String> {
    let max = config.max_bytes().to_string();
    let arguments = [
        "--fail",
        "--max-filesize",
        &max,
        "--output",
        text(file)?,
        "--url",
        &release.image,
    ];
    curl(config, running, &arguments)?;
    check_download(release, file)
}

/// Only catches a broken download: whoever could change the image could change GitHub's answer too.
fn check_download(release: &Release, file: &Path) -> Result<(), String> {
    let mut image = fs::File::open(file).map_err(at(file))?;
    let size = image.metadata().map_err(at(file))?.len();
    must(size == release.size, "the download is incomplete")?;
    let mut digest = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let mut buffer = vec![0; 1 << 20];
    loop {
        match image.read(&mut buffer).map_err(at(file))? {
            0 => break,
            count => digest.update(&buffer[..count]),
        }
    }
    let hex: String = digest
        .finish()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    must(hex == release.sha256, "the download is damaged")
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    /// GitHub's answer about a release of Porthole, with Taillight's names and addresses.
    const ANSWER: &[u8] = include_bytes!("testdata.json");

    fn parse(change: impl FnOnce(&mut Value)) -> Result<Release, String> {
        let mut json: Value = serde_json::from_slice(ANSWER).unwrap();
        change(&mut json);
        Release::parse(&serde_json::to_vec(&json).unwrap(), &Config::built_in())
    }

    #[test]
    fn a_release_is_read_from_githubs_answer() {
        assert_eq!(
            parse(|_| ()).unwrap(),
            Release {
                version: "0.1.1-120".parse().unwrap(),
                image: "https://github.com/brianmacy/taillight/releases/download/v0.1.1/Taillight-0.1.1-120.dmg".into(),
                size: 17171429,
                sha256: "9183894e82c768647986dd47242f4eceb6e0acf453df862d10ddb5a661e47825".into(),
            }
        );
    }

    #[test]
    fn anything_else_is_refused() {
        let refused = |change: fn(&mut Value)| parse(change).is_err();
        assert!(refused(|json| json["tag_name"] = "v0.1.1-rc1".into()));
        assert!(refused(|json| json["tag_name"] = "0.1.1".into()));
        assert!(refused(|json| json["prerelease"] = true.into()));
        assert!(refused(|json| json["draft"] = true.into()));
        // The tag names another version than the files.
        assert!(refused(|json| json["tag_name"] = "v0.1.2".into()));
        assert!(refused(
            |json| json["assets"][0]["name"] = "Taillight-0.1.1.dmg".into()
        ));
        // Which of two builds is meant?
        assert!(refused(
            |json| json["assets"][1]["name"] = "Taillight-0.1.1-121.dmg".into()
        ));
        assert!(refused(|json| json["assets"][0]["browser_download_url"] =
            "https://example.com/v0.1.1/Taillight-0.1.1-120.dmg".into()));
        assert!(refused(|json| json["assets"][0]["digest"] = Value::Null));
        assert!(refused(
            |json| json["assets"][0]["digest"] = "sha1:0123".into()
        ));
        assert!(refused(|json| json["assets"][0]["state"] = "starter".into()));
        assert!(refused(
            |json| json["assets"][0]["size"] = (300u64 << 20).into()
        ));
        assert!(refused(|json| {
            json["assets"].as_array_mut().unwrap().remove(0);
        }));
    }

    #[test]
    fn a_broken_download_is_refused() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("image.dmg");
        fs::write(&file, b"hello\n").unwrap();
        let mut release = parse(|_| ()).unwrap();
        release.size = 6;
        release.sha256 = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03".into();
        check_download(&release, &file).unwrap();
        release.size = 7;
        assert!(check_download(&release, &file).is_err());
        release.size = 6;
        release.sha256 = release.sha256.replace('5', "6");
        assert!(check_download(&release, &file).is_err());
    }
}
