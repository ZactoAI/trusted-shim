//! Checks the Authority's proofs against the signed decisions this node acted on
//! (`trusted_rail_execution::Client::check`). It reports what it finds and changes
//! nothing: requests are authorized without it, by the signed decisions alone.
use crate::{Error, Result};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio_util::sync::CancellationToken;
use trusted_rail_execution::{Authority, Client, Outcome, ProofVerifier, Receipt};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub mode: Mode,
    /// Every guest the Authority may prove with. One it starts to use later is reported
    /// as overdue, never as a bad proof.
    pub programs: Vec<Program>,
    /// How long a decision may wait for its proof before that is reported.
    #[serde(default = "an_hour")]
    pub overdue_s: u64,
}
fn an_hour() -> u64 {
    3600
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Findings are logged and kept in the node's journal.
    Report,
}
/// A guest whose compressed proofs the node accepts. The Authority's
/// `guest/program.json` has the two hashes; the file is its `guest/vk.bin`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    pub program_vkey_hash: String,
    pub stark_vk_sha256: String,
    pub stark_vk_file: PathBuf,
}

/// How often due checks are looked for, and the most made each time.
const ROUND: Duration = Duration::from_secs(30);
const PER_ROUND: usize = 64;
/// The shortest and longest wait before asking about a decision again.
const AGAIN: (u64, u64) = (60, 3600);
/// A decision is given up after this long without a proof.
const GIVEN_UP: u64 = 7 * 24 * 3600;

fn db<T>(result: rusqlite::Result<T>) -> Result<T> {
    result.map_err(|_| Error::Unavailable)
}
pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |t| t.as_secs())
}

/// The decisions that wait for a check, and the findings, beside the receipts.
#[derive(Clone)]
pub(crate) struct Journal(pub Arc<Mutex<Connection>>);
struct Waiting {
    sandbox: String,
    request: String,
    receipt: String,
    since: u64,
    invalid: bool,
    overdue: bool,
}
impl Journal {
    pub fn create(connection: &Connection) -> Result<()> {
        db(connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS mandate_receipts(
            sandbox TEXT NOT NULL, request TEXT NOT NULL, receipt TEXT NOT NULL,
            PRIMARY KEY(sandbox,request));
            CREATE TABLE IF NOT EXISTS mandate_checks(
            sandbox TEXT NOT NULL, request TEXT NOT NULL, since INTEGER NOT NULL,
            next INTEGER NOT NULL, invalid INTEGER NOT NULL DEFAULT 0,
            overdue INTEGER NOT NULL DEFAULT 0, finding TEXT,
            PRIMARY KEY(sandbox,request));
            CREATE INDEX IF NOT EXISTS mandate_checks_due ON mandate_checks(next) WHERE finding IS NULL;",
        ))
    }
    fn connection(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.0.lock().map_err(|_| Error::Unavailable)
    }
    /// Keeps a dispatched request's receipt. The signed decision in it is kept only for a
    /// check. `None` records a request passed to a platform host without the Authority.
    pub fn remember(
        &self,
        sandbox: &str,
        request: &str,
        receipt: Option<&Receipt>,
        check_at: Option<u64>,
    ) -> Result<()> {
        let body = serde_json::to_string(&receipt).map_err(|_| Error::InvalidContract)?;
        let check_at = check_at.filter(|_| receipt.is_some());
        let mut connection = self.connection()?;
        let tx = db(connection.transaction())?;
        db(tx.execute(
            "INSERT INTO mandate_receipts VALUES(?1,?2,CASE WHEN ?4 THEN ?3 ELSE json_remove(?3,'$.signed') END)",
            params![sandbox, request, body, check_at.is_some()],
        ))?;
        if let Some(now) = check_at {
            db(tx.execute(
                "INSERT INTO mandate_checks(sandbox,request,since,next) VALUES(?1,?2,?3,?4)",
                params![sandbox, request, now, now + AGAIN.0],
            ))?;
        }
        db(tx.commit())
    }
    fn due(&self, now: u64) -> Result<Vec<Waiting>> {
        let connection = self.connection()?;
        let mut statement = db(connection.prepare(
            "SELECT sandbox,request,receipt,since,invalid,overdue
             FROM mandate_checks JOIN mandate_receipts USING(sandbox,request)
             WHERE finding IS NULL AND next<=?1 ORDER BY next LIMIT ?2",
        ))?;
        let rows = db(statement.query_map(params![now, PER_ROUND], |r| {
            Ok(Waiting {
                sandbox: r.get(0)?,
                request: r.get(1)?,
                receipt: r.get(2)?,
                since: r.get(3)?,
                invalid: r.get(4)?,
                overdue: r.get(5)?,
            })
        }))?;
        db(rows.collect())
    }
    fn again(&self, w: &Waiting, next: u64) -> Result<()> {
        db(self.connection()?.execute(
            "UPDATE mandate_checks SET next=?3,invalid=?4,overdue=?5 WHERE sandbox=?1 AND request=?2",
            params![w.sandbox, w.request, next, w.invalid, w.overdue],
        ))?;
        Ok(())
    }
    /// The check has ended without a finding: the signed decision is no longer needed.
    fn done(&self, w: &Waiting) -> Result<()> {
        let mut connection = self.connection()?;
        let tx = db(connection.transaction())?;
        for sql in [
            "DELETE FROM mandate_checks WHERE sandbox=?1 AND request=?2",
            "UPDATE mandate_receipts SET receipt=json_remove(receipt,'$.signed') WHERE sandbox=?1 AND request=?2",
        ] {
            db(tx.execute(sql, params![w.sandbox, w.request]))?;
        }
        db(tx.commit())
    }
    /// Keeps the signed decision with what contradicts it.
    fn found(&self, w: &Waiting, finding: &str) -> Result<()> {
        db(self.connection()?.execute(
            "UPDATE mandate_checks SET finding=?3 WHERE sandbox=?1 AND request=?2",
            params![w.sandbox, w.request, finding],
        ))?;
        Ok(())
    }
}

pub(crate) struct Checker<A> {
    pub journal: Journal,
    pub client: Arc<Client<A>>,
    pub verifier: Arc<dyn ProofVerifier>,
    pub overdue_s: u64,
}
impl<A: Authority + 'static> Checker<A> {
    pub async fn run(self, stop: CancellationToken) {
        while tokio::time::timeout(ROUND, stop.cancelled()).await.is_err() {
            if let Err(error) = self.round(now()).await {
                tracing::warn!(%error, "mandate proofs were not checked");
            }
        }
    }
    async fn round(&self, now: u64) -> Result<()> {
        let (mut overdue, mut given_up, mut unanswered) = (0, 0, None);
        for mut w in self.journal.due(now)? {
            let outcomes = match self.check(&w.receipt).await {
                Ok(outcomes) => outcomes,
                Err(error) => {
                    unanswered = Some(error);
                    Vec::new()
                }
            };
            let has = |outcome| outcomes.contains(&outcome);
            let finding = if has(Outcome::Contradicts) {
                Some("a valid proof covers another decision than the signed one")
            } else if has(Outcome::Invalid) && w.invalid {
                Some("the proof is invalid under its approved program")
            } else {
                None
            };
            if let Some(finding) = finding {
                self.journal.found(&w, finding)?;
                tracing::error!(sandbox = %w.sandbox, request = %w.request, finding, "mandate proof check failed");
                continue;
            }
            if !outcomes.is_empty() && outcomes.iter().all(|o| *o == Outcome::Valid) {
                self.journal.done(&w)?;
                continue;
            }
            // An invalid proof is fetched once more before it counts.
            w.invalid = has(Outcome::Invalid);
            let age = now.saturating_sub(w.since);
            if age >= GIVEN_UP {
                given_up += 1;
                self.journal.done(&w)?;
                continue;
            }
            if age >= self.overdue_s && !w.overdue {
                w.overdue = true;
                overdue += 1;
            }
            self.journal.again(&w, now + age.clamp(AGAIN.0, AGAIN.1))?;
        }
        // One line for all: a prover outage delays every decision together.
        if overdue > 0 {
            tracing::warn!(
                decisions = overdue,
                after_s = self.overdue_s,
                "mandate proofs are overdue, or by a program this node has not approved"
            );
        }
        if given_up > 0 {
            tracing::warn!(decisions = given_up, "mandate decisions were never proven");
        }
        if let Some(error) = unanswered {
            tracing::warn!(%error, "the Authority did not answer about its proofs");
        }
        Ok(())
    }
    /// Verifying takes a while, so it runs off the threads that serve requests.
    async fn check(
        &self,
        receipt: &str,
    ) -> std::result::Result<Vec<Outcome>, trusted_rail_execution::Error> {
        use trusted_rail_execution::Error::{Invalid, Unavailable};
        let receipt: Receipt = serde_json::from_str(receipt).map_err(|_| Invalid)?;
        let (client, verifier) = (self.client.clone(), self.verifier.clone());
        let runtime = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            runtime.block_on(client.check(&receipt, verifier.as_ref()))
        })
        .await
        .map_err(|_| Unavailable)?
    }
}

/// The verifier of a build with Ziren's.
pub(crate) fn verifier(config: &Config) -> Result<Arc<dyn ProofVerifier>> {
    #[cfg(feature = "ziren")]
    return Ok(Arc::new(crate::ziren::CompressedVerifier::new(
        &config.programs,
    )?));
    #[cfg(not(feature = "ziren"))]
    {
        let _ = config;
        Err(Error::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use trusted_rail::{rego, DecisionRecord};
    use trusted_rail_execution::{
        sign, Begin, Claim, Completion, Error as Rail, Evaluation, ProofRequest, Proofs, Request,
        Run, Signed, Signer, Snapshot, State,
    };

    fn record(n: u8) -> DecisionRecord {
        let root = |n: u8| hex::encode([n; 32]);
        serde_json::from_value(json!({
            "execution":{"namespace":"owner","workload":"a","allocation_id":"chain","lease_id":"chain","generation":1,"node_id":"authority"},
            "policy":{"issuer":"authority","policy_id":"a","version":1,"sha256":root(9)},
            "engine":rego::engine_profile(),"action_id":format!("action-{n}"),"request_sha256":root(n),"context_sha256":root(n),
            "previous_state_root":root(n),"next_state_root":root(n+1),"decision":"allow","reason_codes":[],
            "validity":{"not_before":0,"expires_at":u32::MAX}
        }))
        .unwrap()
    }
    /// Answers about proofs with the outcome a test asks for.
    struct Service(Signer, Arc<Mutex<Option<Outcome>>>);
    impl Service {
        fn answer(&self, request: &Request, state: State, claim: Option<String>) -> Signed {
            let snapshot = Snapshot {
                protocol: 2,
                id: request.id().unwrap(),
                request_sha256: request.digest().unwrap(),
                state,
                created_at: now(),
                expires_at: now() + 60,
                claim,
                evaluations: vec![Evaluation {
                    mandate: "a".into(),
                    generation: 1,
                    revision: 1,
                    recorded: true,
                    record: record(2),
                }],
                result: None,
            };
            sign(&snapshot, &self.0).unwrap()
        }
    }
    #[async_trait::async_trait]
    impl Authority for Service {
        async fn prepare(&self, r: &Request) -> std::result::Result<Signed, Rail> {
            Ok(self.answer(r, State::Prepared, None))
        }
        async fn claim(&self, c: &Claim) -> std::result::Result<Signed, Rail> {
            Ok(self.answer(&c.request, State::Dispatched, Some(c.nonce.clone())))
        }
        async fn complete(&self, _: &Completion) -> std::result::Result<Signed, Rail> {
            Err(Rail::Unavailable)
        }
        async fn proofs(&self, ask: &ProofRequest) -> std::result::Result<Proofs, Rail> {
            let outcome = self.1.lock().unwrap().ok_or(Rail::Unavailable)?;
            let run = Run {
                mandate: "a".into(),
                generation: 1,
                position: usize::from(outcome != Outcome::Contradicts),
                program_vkey_hash: format!("{outcome:?}"),
                records: vec![record(1), record(2)],
                receipt: None,
            };
            Ok(Proofs {
                id: ask.request.id()?,
                runs: vec![(outcome != Outcome::Unproven).then_some(run)],
            })
        }
    }
    struct Verifier;
    impl ProofVerifier for Verifier {
        fn verify(&self, program: &str, _: &[u8], _: Option<&[u8]>) -> Outcome {
            match program {
                "Invalid" => Outcome::Invalid,
                "UnknownProgram" => Outcome::UnknownProgram,
                _ => Outcome::Valid,
            }
        }
    }

    struct Setup {
        checker: Checker<Service>,
        answer: Arc<Mutex<Option<Outcome>>>,
        start: u64,
    }
    impl Setup {
        /// One dispatched request, whose check starts now.
        async fn new() -> Self {
            let signer = Signer::new(vec![Box::new(ed25519_dalek::SigningKey::from_bytes(
                &[1; 32],
            ))])
            .unwrap();
            let keys = signer.public_keys();
            let answer = Arc::new(Mutex::new(Some(Outcome::Unproven)));
            let connection = Connection::open_in_memory().unwrap();
            Journal::create(&connection).unwrap();
            let checker = Checker {
                journal: Journal(Arc::new(Mutex::new(connection))),
                client: Arc::new(Client::new(Service(signer, answer.clone()), keys)),
                verifier: Arc::new(Verifier),
                overdue_s: 3600,
            };
            let start = now();
            let receipt = Self::dispatch(&checker).await;
            checker
                .journal
                .remember("sandbox", "request", Some(&receipt), Some(start))
                .unwrap();
            Self {
                checker,
                answer,
                start,
            }
        }
        async fn dispatch(checker: &Checker<Service>) -> Receipt {
            let request = serde_json::from_value(json!({"binding":{"issuer":"clawup","owner":"owner","agent":"agent","names":["a"],
                "execution":{"namespace":"tenant","workload":"agent","allocation_id":"allocation","lease_id":"lease","generation":1,"node_id":"node"},
                "capabilities":["http-mandates-v2"]},"action_id":"action","kind":"http_request","payload_sha256":"aa".repeat(32),
                "action":{"operation":"http.request","resource":"https://example.com","parameters":{}}})).unwrap();
            match checker.client.begin(request).await.unwrap() {
                Begin::Dispatch(permit) => permit.receipt(),
                Begin::Completed(_) => panic!("not dispatched"),
            }
        }
        /// A round `after` seconds later, answered with `outcome`: what the journal has then.
        async fn round(&self, after: u64, outcome: Option<Outcome>) -> Option<(bool, bool, bool)> {
            *self.answer.lock().unwrap() = outcome;
            self.checker.round(self.start + after).await.unwrap();
            use rusqlite::OptionalExtension;
            self.checker
                .journal
                .connection()
                .unwrap()
                .query_row(
                    "SELECT invalid,overdue,finding IS NOT NULL FROM mandate_checks",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .unwrap()
        }
        /// The stored receipt, and whether it has the signed decision.
        fn stored(&self) -> (Receipt, bool) {
            let connection = self.checker.journal.connection().unwrap();
            let text: String = connection
                .query_row("SELECT receipt FROM mandate_receipts", [], |r| r.get(0))
                .unwrap();
            (
                serde_json::from_str(&text).unwrap(),
                text.contains("\"signed\""),
            )
        }
    }
    const WAITING: Option<(bool, bool, bool)> = Some((false, false, false));
    const FOUND: bool = true;

    #[tokio::test]
    async fn a_valid_proof_ends_the_check() {
        let s = Setup::new().await;
        // Not due yet, then not proven yet.
        assert_eq!(s.round(59, Some(Outcome::Valid)).await, WAITING);
        assert_eq!(s.round(60, Some(Outcome::Unproven)).await, WAITING);
        assert!(s.stored().1);
        assert_eq!(s.round(120, Some(Outcome::Valid)).await, None);
        // The receipt still reports the request's outcome.
        assert!(!s.stored().1);
    }

    #[tokio::test]
    async fn evidence_is_a_finding_and_is_kept() {
        let s = Setup::new().await;
        assert_eq!(
            s.round(60, Some(Outcome::Contradicts)).await,
            Some((false, false, FOUND))
        );
        assert!(s.stored().1);

        // An invalid proof counts when it is invalid again.
        let s = Setup::new().await;
        let once = Some((true, false, false));
        assert_eq!(s.round(60, Some(Outcome::Invalid)).await, once);
        assert_eq!(
            s.round(120, Some(Outcome::Invalid)).await,
            Some((true, false, FOUND))
        );
        let s = Setup::new().await;
        assert_eq!(s.round(60, Some(Outcome::Invalid)).await, once);
        assert_eq!(s.round(120, Some(Outcome::Valid)).await, None);
    }

    #[tokio::test]
    async fn a_late_or_unknown_proof_is_no_finding() {
        for outcome in [
            Some(Outcome::Unproven),
            Some(Outcome::UnknownProgram),
            None, // the Authority is unreachable
        ] {
            let s = Setup::new().await;
            assert_eq!(s.round(60, outcome).await, WAITING);
            assert_eq!(s.round(3600, outcome).await, Some((false, true, false)));
            assert_eq!(s.round(8000, outcome).await, Some((false, true, false)));
            assert_eq!(s.round(GIVEN_UP, outcome).await, None);
            assert!(!s.stored().1);
        }
    }

    #[tokio::test]
    async fn without_a_check_no_decision_is_kept() {
        let s = Setup::new().await;
        let receipt = Setup::dispatch(&s.checker).await;
        let journal = &s.checker.journal;
        journal
            .remember("sandbox", "unchecked", Some(&receipt), None)
            .unwrap();
        journal
            .remember("sandbox", "platform", None, Some(0))
            .unwrap();
        let connection = journal.connection().unwrap();
        let count = |sql: &str| connection.query_row(sql, [], |r| r.get::<_, i64>(0));
        assert_eq!(count("SELECT COUNT(*) FROM mandate_checks").unwrap(), 1);
        assert_eq!(
            count(
                "SELECT COUNT(*) FROM mandate_receipts WHERE request='platform' AND receipt='null'"
            )
            .unwrap(),
            1
        );
        assert_eq!(
            count("SELECT COUNT(*) FROM mandate_receipts WHERE json_extract(receipt,'$.signed') IS NULL").unwrap(),
            2
        );
    }
}
