//! The per-host manual-review checklist.
//!
//! Automated scanning finds broad, known and pattern-detectable problems. It does NOT reliably find business-logic
//! flaws: privilege escalation by self-registration, mass assignment, broken object-level access control. Those need
//! a human. Instead of pretending a scanner covers them, every host gets a short list of where to look, tailored by
//! what the scan noticed about the site (login, sign-up, API, uploads, WordPress, checkout...).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewItem {
    /// The area to look at.
    pub area: String,
    /// Why a scanner cannot answer it / what the scan noticed.
    pub why: String,
    /// What a human should do.
    pub how: String,
}

fn item(area: &str, why: &str, how: &str) -> ReviewItem {
    ReviewItem { area: area.into(), why: why.into(), how: how.into() }
}

/// Always included: the four areas behind most serious findings that no scanner can reach.
fn baseline() -> Vec<ReviewItem> {
    vec![
        item(
            "Authentication and session handling",
            "A scanner can see cookie flags, not whether sessions are bound to the user, expire, or survive logout and password change.",
            "Log in as two users; confirm a session ID cannot be reused after logout or a password change, cannot be fixed before login, and that sensitive actions re-ask for the password.",
        ),
        item(
            "Role and privilege handling",
            "Which role may do what is business logic. Nothing in an HTTP response says a 'user' should not reach an 'admin' function.",
            "List every role and every privileged action; try each action as each lower role and as an anonymous user, including by guessing admin URLs and replaying admin requests with a low-privilege session.",
        ),
        item(
            "Object ownership (IDOR / broken object-level authorization)",
            "A request for someone else's record looks identical to a request for your own; only the server knows who may see it.",
            "With two ordinary accounts, take every request that carries an ID (URL, body, header) and replay it as the other account. Check lists, exports, downloads, and 'GET by id' alike.",
        ),
        item(
            "Multi-step flows and business rules",
            "A scanner tests one request at a time; flaws live in sequences (skip a step, repeat a step, change order, race two requests).",
            "Walk each multi-step process (sign-up, payment, approval, password change) and try skipping steps, replaying earlier steps, going backwards, and sending requests in parallel.",
        ),
    ]
}

/// The checklist for a host, given what the scan noticed. Deterministic order.
pub fn build(signals: &BTreeSet<String>) -> Vec<ReviewItem> {
    let has = |s: &str| signals.contains(s);
    let mut v = baseline();
    if has("registration") {
        v.push(item(
            "Self-registration and privilege escalation",
            "A sign-up page was found. Mass assignment through extra fields (role, is_admin, tenant) is invisible to a scanner.",
            "Register an account and add unexpected fields to the request (role, isAdmin, group, tenant_id, verified, plan). Confirm the server ignores them, and that you cannot claim another tenant's invite or email.",
        ));
    }
    if has("login") {
        v.push(item(
            "Login, lockout and account recovery",
            "A login form exists. This tool never submits credentials, so it cannot test lockout or reset flows.",
            "Against your OWN test account: check lockout/throttling, that error messages do not reveal whether an account exists, that password reset tokens are single-use, short-lived and bound to the account, and that MFA cannot be bypassed.",
        ));
    }
    if has("password-reset") {
        v.push(item(
            "Password reset flow",
            "A reset flow was linked. Weak tokens and host-header poisoning are logic flaws.",
            "Request resets for your own test account: check token length/randomness, expiry, reuse, that the link host cannot be influenced by the Host header, and that old sessions end after a reset.",
        ));
    }
    if has("api") {
        v.push(item(
            "API authorization and mass assignment",
            "API routes were seen. Whether each route enforces authorization per object and per field cannot be inferred from the shape of a response.",
            "For each route: call it anonymously, as a low-privilege user, and as another tenant; send extra JSON fields on create/update; check that list endpoints are scoped to the caller and that errors do not leak data.",
        ));
    }
    if has("graphql") {
        v.push(item(
            "GraphQL authorization and abuse limits",
            "A GraphQL endpoint answered. Field-level authorization and cost limits are application logic.",
            "Check introspection exposure, field-level access per role, query depth/complexity limits, batching/alias abuse, and that every resolver enforces ownership.",
        ));
    }
    if has("upload") {
        v.push(item(
            "File upload handling",
            "An upload form was found. Whether dangerous files are accepted, stored somewhere executable, or served back unsafely needs deliberate tests.",
            "Check allowed types by content (not extension), size limits, storage outside the web root, randomised names, no script execution in the upload path, and that downloads set a safe Content-Type and Content-Disposition.",
        ));
    }
    if has("checkout") {
        v.push(item(
            "Payments, pricing and race conditions",
            "A cart/checkout flow was linked. Price, quantity, coupon and refund rules are business logic.",
            "Try tampering with price, quantity (negative, huge, decimal), currency and discount fields; reuse single-use coupons; submit the same action in parallel; replay a completed payment callback.",
        ));
    }
    if has("admin") {
        v.push(item(
            "Administrative interfaces",
            "Admin or management links were found.",
            "Confirm they are not reachable without strong authentication and MFA from the internet, that admin actions are authorised server-side (not just hidden in the UI), and that they are logged.",
        ));
    }
    if has("wordpress") {
        v.push(item(
            "WordPress plugin and REST authorization",
            "WordPress was identified. Plugin endpoints (admin-ajax, REST routes) often skip capability and nonce checks, which only a code or authenticated review reveals.",
            "Inventory plugins and themes, review which are unmaintained, and for each custom or high-risk plugin test its AJAX/REST actions as an anonymous and a subscriber-level user.",
        ));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sigs(s: &[&str]) -> BTreeSet<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn every_host_gets_the_four_baseline_areas_even_with_no_signals() {
        let v = build(&BTreeSet::new());
        assert_eq!(v.len(), 4);
        for want in ["Authentication", "Role and privilege", "Object ownership", "Multi-step"] {
            assert!(v.iter().any(|i| i.area.contains(want)), "missing {want}");
        }
    }

    #[test]
    fn signals_add_tailored_items_in_a_stable_order() {
        let v = build(&sigs(&["wordpress", "api", "registration", "upload", "login"]));
        let areas: Vec<&str> = v.iter().map(|i| i.area.as_str()).collect();
        assert!(areas.iter().any(|a| a.contains("Self-registration")) && areas.iter().any(|a| a.contains("File upload")) && areas.iter().any(|a| a.contains("WordPress")));
        assert_eq!(build(&sigs(&["wordpress", "api", "registration", "upload", "login"])), v, "deterministic");
        assert!(v.len() > 4);
    }

    #[test]
    fn unknown_signals_are_ignored_and_every_item_is_actionable() {
        assert_eq!(build(&sigs(&["not-a-signal"])).len(), 4);
        for i in build(&sigs(&["registration", "login", "password-reset", "api", "graphql", "upload", "checkout", "admin", "wordpress"])) {
            assert!(!i.area.is_empty() && i.why.len() > 20 && i.how.len() > 40, "{}", i.area);
        }
    }
}
