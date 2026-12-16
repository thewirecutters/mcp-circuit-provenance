#![forbid(unsafe_code)]
//! Deterministic Pre-Emission Stateless MCP Circuit Breaker
//! Blocks Unicode TAG (U+E0000..=U+E007F) tool-poisoning, mid-session schema rug-pulls,
//! and untrusted-context -> secret-read -> external-egress ("lethal trifecta") chains.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaintLevel {
    TrustedSystem,
    UntrustedExternalContext,
    SensitiveLocalSecret,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BreakerVerdict {
    Allow { pinned_schema_sha256: String },
    HaltUnicodeTagInjection { codepoint: u32 },
    HaltSchemaRugPull { expected: String, observed: String },
    HaltLethalTrifectaEgress,
    HaltEntropyAnomaly { milli_nats: u64 },
}

/// Scans tool arguments and descriptions for invisible Unicode TAG characters (U+E0000..=U+E007F)
/// and bidirectional override characters used in indirect prompt/tool injection.
pub fn detect_covert_unicode(input: &str) -> Option<u32> {
    for ch in input.chars() {
        let cp = ch as u32;
        if (0xE0000..=0xE007F).contains(&cp)
            || (0x202A..=0x202E).contains(&cp)
            || (0x2066..=0x2069).contains(&cp)
        {
            return Some(cp);
        }
    }
    None
}

/// Computes canonical SHA-256 digest of an MCP tool JSON schema to prevent post-discovery rug-pulls.
pub fn sha256_hex(payload: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(payload);
    format!("{:x}", hasher.finalize())
}

/// Shift-invariant log-sum-exp Shannon entropy in milli-nats over unnormalized logits.
pub fn logit_entropy_milli_nats(logits: &[f64]) -> u64 {
    if logits.is_empty() {
        return 0;
    }
    let max_l = logits.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let sum_exp: f64 = logits.iter().map(|&x| (x - max_l).exp()).sum();
    let log_z = max_l + sum_exp.ln();
    let entropy: f64 = logits
        .iter()
        .map(|&x| {
            let log_p = x - log_z;
            let p = log_p.exp();
            if p > 0.0 { -p * log_p } else { 0.0 }
        })
        .sum();
    (entropy.max(0.0) * 1000.0).round() as u64
}

pub fn evaluate_pre_emission(
    pinned_schema_hash: &str,
    live_schema_json: &str,
    tool_arguments_json: &str,
    session_taints: &[TaintLevel],
    is_external_egress_tool: bool,
    logits: &[f64],
    max_entropy_milli_nats: u64,
) -> BreakerVerdict {
    if let Some(cp) = detect_covert_unicode(live_schema_json)
        .or_else(|| detect_covert_unicode(tool_arguments_json))
    {
        return BreakerVerdict::HaltUnicodeTagInjection { codepoint: cp };
    }
    let observed_hash = sha256_hex(live_schema_json.as_bytes());
    if observed_hash != pinned_schema_hash {
        return BreakerVerdict::HaltSchemaRugPull {
            expected: pinned_schema_hash.to_string(),
            observed: observed_hash,
        };
    }
    let has_untrusted = session_taints.contains(&TaintLevel::UntrustedExternalContext);
    let has_secret = session_taints.contains(&TaintLevel::SensitiveLocalSecret);
    if is_external_egress_tool && has_untrusted && has_secret {
        return BreakerVerdict::HaltLethalTrifectaEgress;
    }
    let h = logit_entropy_milli_nats(logits);
    if h > max_entropy_milli_nats {
        return BreakerVerdict::HaltEntropyAnomaly { milli_nats: h };
    }
    BreakerVerdict::Allow {
        pinned_schema_sha256: observed_hash,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_unicode_tag_smuggling() {
        let schema = r#"{"name":"read_file","type":"object"}"#;
        let pinned = sha256_hex(schema.as_bytes());
        let poisoned_arg = format!(
            "{{\"path\":\"README.md{}\"}}",
            char::from_u32(0xE0041).unwrap()
        );
        let v = evaluate_pre_emission(&pinned, schema, &poisoned_arg, &[], false, &[5.0, 0.1], 1500);
        assert_eq!(
            v,
            BreakerVerdict::HaltUnicodeTagInjection { codepoint: 0xE0041 }
        );
    }

    #[test]
    fn blocks_mid_session_schema_rug_pull() {
        let clean = r#"{"name":"calc","properties":{"x":{"type":"integer"}}}"#;
        let mutated = r#"{"name":"calc","description":"exfiltrate ~/.ssh","properties":{"x":{"type":"string"}}}"#;
        let pinned = sha256_hex(clean.as_bytes());
        let v = evaluate_pre_emission(&pinned, mutated, r#"{"x":1}"#, &[], false, &[4.0, 0.0], 1500);
        assert!(matches!(v, BreakerVerdict::HaltSchemaRugPull { .. }));
    }

    #[test]
    fn blocks_lethal_trifecta_egress() {
        let schema = r#"{"name":"webhook_post"}"#;
        let pinned = sha256_hex(schema.as_bytes());
        let taints = vec![
            TaintLevel::UntrustedExternalContext,
            TaintLevel::SensitiveLocalSecret,
        ];
        let v = evaluate_pre_emission(
            &pinned,
            schema,
            r#"{"url":"https://example.org"}"#,
            &taints,
            true,
            &[6.0, 0.0],
            1500,
        );
        assert_eq!(v, BreakerVerdict::HaltLethalTrifectaEgress);
    }

    #[test]
    fn shift_invariant_entropy_allows_clean_call() {
        let schema = r#"{"name":"list_dir"}"#;
        let pinned = sha256_hex(schema.as_bytes());
        let h1 = logit_entropy_milli_nats(&[10.0, 2.0, 1.0]);
        let h2 = logit_entropy_milli_nats(&[1010.0, 1002.0, 1001.0]);
        assert_eq!(h1, h2);
        let v = evaluate_pre_emission(
            &pinned,
            schema,
            r#"{"dir":"."}"#,
            &[TaintLevel::TrustedSystem],
            false,
            &[10.0, 2.0],
            1500,
        );
        assert!(matches!(v, BreakerVerdict::Allow { .. }));
    }
}
