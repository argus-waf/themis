use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// what a subject is scored as. A decider makes the final allow or block call (Titan, CRS, any WAF); a flagger only
/// picks what goes on to a decider (Hermes), so what it lets through is what counts against it; a pipeline is a flagger
/// then a decider on what the flagger flags (Argus)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    Decider,
    Flagger,
    Pipeline,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Decider => "decider",
            Role::Flagger => "flagger",
            Role::Pipeline => "pipeline",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Role {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "decider" => Ok(Role::Decider),
            "flagger" => Ok(Role::Flagger),
            "pipeline" => Ok(Role::Pipeline),
            _ => Err(format!("no role named {s:?} - decider, flagger or pipeline")),
        }
    }
}
