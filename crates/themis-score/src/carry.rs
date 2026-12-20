use serde_json::Value;

use crate::{BudgetedAggregates, Score};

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
        // the interval is the look's, but whether it is approximate follows from the spreads and the rule in force
        let mut kept = o.clone();
        if let Some(a) = m.get("approximate") {
            kept.insert("approximate".into(), a.clone());
        }
        *new = Value::Object(kept);
        reflag_value(new);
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

/// a budgeted set's kept aggregates with every clustered rate's approximate mark read again from its stored spread
/// and method - no number changes, and the rule is the one `Rate::clustered` applies today
pub fn reflag(b: &BudgetedAggregates) -> BudgetedAggregates {
    let mut v = serde_json::to_value(b).expect("kept aggregates serialize");
    reflag_value(&mut v);
    serde_json::from_value(v).expect("reflagging keeps the shape")
}

fn reflag_value(v: &mut Value) {
    match v {
        Value::Object(m) => {
            let method = m.get("method").and_then(Value::as_str).map(str::to_string);
            if let (Some(method), Some(Value::Object(s))) = (method, m.get_mut("spread"))
                && let Some(w) = s.get("with_error").and_then(Value::as_u64)
            {
                s.insert("approximate".into(), Value::Bool(themis_metrics::approximate(w, &method)));
            }
            for x in m.values_mut() {
                reflag_value(x);
            }
        }
        Value::Array(a) => a.iter_mut().for_each(reflag_value),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn without_marks(v: &mut Value) {
        match v {
            Value::Object(m) => {
                m.remove("approximate");
                m.values_mut().for_each(without_marks);
            }
            Value::Array(a) => a.iter_mut().for_each(without_marks),
            _ => {}
        }
    }

    #[test]
    fn reflagging_reads_each_mark_again_and_moves_no_number() {
        let spread = |w: u64, a: bool| json!({"clusters": 446, "with_error": w, "top5_share": 0.4, "approximate": a});
        let mut v = json!({
            "value": {"hits": 40, "n": 9000, "value": 0.0044, "lo": 0.003, "hi": 0.006,
                      "method": "site-bootstrap-95/2000/s", "spread": spread(28, true)},
            "cells": [{"key": "a", "rate": {"hits": 5, "n": 900, "method": "payload-bootstrap-95/2000/s", "spread": spread(5, false)}}],
            "fallback": {"hits": 1, "n": 2, "method": "wilson-95", "spread": spread(40, false)},
        });
        let before = v.clone();
        reflag_value(&mut v);
        assert_eq!(v["value"]["spread"]["approximate"], false, "28 sites with an error is enough");
        assert_eq!(v["cells"][0]["rate"]["spread"]["approximate"], true, "5 is not");
        assert_eq!(v["fallback"]["spread"]["approximate"], true, "a wilson fallback always is");
        let (mut a, mut b) = (before, v);
        without_marks(&mut a);
        without_marks(&mut b);
        assert_eq!(a, b);
    }

    #[test]
    fn a_kept_interval_takes_its_mark_from_the_new_score() {
        let old = json!({"ts": {"value": 96.0, "lo": 95.1, "hi": 96.8, "method": KEPT, "approximate": true}});
        let mut new = json!({"ts": {"value": 96.0, "lo": null, "hi": null, "method": KEPT, "approximate": false}});
        let mut carried = Vec::new();
        walk(Some(&old), &mut new, "", &mut carried).unwrap();
        assert_eq!(new, json!({"ts": {"value": 96.0, "lo": 95.1, "hi": 96.8, "method": KEPT, "approximate": false}}));
        assert_eq!(carried, ["ts"]);
        let mut moved = json!({"ts": {"value": 95.0, "lo": null, "hi": null, "method": KEPT, "approximate": false}});
        assert!(walk(Some(&old), &mut moved, "", &mut Vec::new()).is_err(), "a point value may never move");
    }
}
