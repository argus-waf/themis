use serde_json::Value;

use crate::Score;

/// the method of an interval taken from the aggregates kept at a look
pub const KEPT: &str = "kept from the look";
/// the method of an interval that needs a budgeted set's per-row decisions, which a later score never has
pub const NEEDS_THE_LOOK: &str = "needs the look";

/// fields a draw makes - everything else in a figure is a point value the re-score must reproduce
const DRAWN: [&str; 5] = ["lo", "hi", "method", "spread", "approximate"];

/// takes every figure `new` marks as kept from the look, or as needing it, whole from the same place in `old` - the
/// score written when the look was open - once its point values agree. Returns the paths it took
pub fn carry_kept(old: &Score, new: &mut Score) -> Result<Vec<String>, String> {
    let was = serde_json::to_value(old).map_err(|e| e.to_string())?;
    let mut now = serde_json::to_value(&*new).map_err(|e| e.to_string())?;
    let mut carried = Vec::new();
    walk(Some(&was), &mut now, "", &mut carried)?;
    if !carried.is_empty() {
        *new = serde_json::from_value(now).map_err(|e| e.to_string())?;
    }
    Ok(carried)
}

fn walk(old: Option<&Value>, new: &mut Value, path: &str, carried: &mut Vec<String>) -> Result<(), String> {
    if let Value::Object(m) = &*new
        && m.get("method").and_then(Value::as_str).is_some_and(|x| x == KEPT || x == NEEDS_THE_LOOK)
    {
        let Some(Value::Object(o)) = old else {
            return Err(format!("{path}: the score written at the look has no such figure to keep"));
        };
        for (k, v) in m.iter().filter(|(k, _)| !DRAWN.contains(&k.as_str())) {
            let at_look = o.get(k).unwrap_or(&Value::Null);
            if at_look != v {
                return Err(format!("{path}.{k}: {v} now and {at_look} at the look - the point values must agree"));
            }
        }
        *new = Value::Object(o.clone());
        carried.push(path.trim_start_matches('.').to_string());
        return Ok(());
    }
    match new {
        Value::Object(m) => {
            for (k, v) in m.iter_mut() {
                walk(old.and_then(|o| o.get(k)), v, &format!("{path}.{k}"), carried)?;
            }
        }
        Value::Array(a) => {
            for (i, v) in a.iter_mut().enumerate() {
                walk(old.and_then(|o| o.get(i)), v, &format!("{path}[{i}]"), carried)?;
            }
        }
        _ => {}
    }
    Ok(())
}
