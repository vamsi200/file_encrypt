use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    io::{self, Write},
    path::PathBuf,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfConfig {
    pub memory_cost: u32, // KiB
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfConfig {
    pub const BALANCED: Self = Self {
        memory_cost: 65536,
        iterations: 3,
        parallelism: 4,
    };

    pub const STRONG: Self = Self {
        memory_cost: 262144,
        iterations: 4,
        parallelism: 4,
    };

    pub const HARDENED: Self = Self {
        memory_cost: 524288,
        iterations: 10,
        parallelism: 4,
    };

    pub fn validate(self) -> io::Result<()> {
        if !(65536..=2097152).contains(&self.memory_cost)
            || !(3..=20).contains(&self.iterations)
            || !(1..=8).contains(&self.parallelism)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "KDF parameters outside supported limits (64–2048 MiB, 3–20 iterations, 1–8 lanes)",
            ));
        }
        Ok(())
    }
}

impl Default for KdfConfig {
    fn default() -> Self {
        Self::HARDENED
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    Nord,
    #[default]
    WarmGraphite,
    Paper,
    Monochrome,
    Gruvbox,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Appearance {
    pub theme: Theme,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub appearance: Appearance,
    pub kdf: KdfConfig,
}

impl Config {
    pub fn path() -> io::Result<PathBuf> {
        let base = env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| env::var_os("HOME").map(|p| PathBuf::from(p).join(".config")))
            .ok_or_else(|| io::Error::other("No config directory available"))?;
        Ok(base.join("file_encrypt/config.toml"))
    }

    pub fn load() -> io::Result<Self> {
        let path = Self::path()?;
        match fs::read_to_string(path) {
            Ok(s) => {
                let c: Self = toml::from_str(&s).map_err(io::Error::other)?;
                c.kdf.validate()?;
                Ok(c)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let c = Self::default();
                c.save()?;
                Ok(c)
            }
            Err(e) => Err(e),
        }
    }

    pub fn save(self) -> io::Result<()> {
        self.kdf.validate()?;
        let path = Self::path()?;
        let parent = path.parent().unwrap();
        fs::create_dir_all(parent)?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        tmp.write_all(
            toml::to_string_pretty(&self)
                .map_err(io::Error::other)?
                .as_bytes(),
        )?;
        tmp.as_file().sync_all()?;
        tmp.persist(path).map_err(|e| e.error)?;
        Ok(())
    }
}
