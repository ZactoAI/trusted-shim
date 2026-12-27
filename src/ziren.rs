//! Reuses the upstream Groth16 verifier, including its recursion VK allowlist.
use crate::{openshell::proofs::Program, proof::*, Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    sync::Mutex,
};
use trusted_rail_execution::Outcome;
use zkm_core_executor::ZKMReduceProof;
use zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2Compress;
use zkm_verifier::{Groth16Verifier, StarkVerifier, GROTH16_VK_BYTES};

pub struct ZirenGroth16Verifier {
    approved: ProgramRef,
    program_vkey_hash: String,
}

/// Public contract-call inputs, exported only after native cryptographic verification.
/// This proves the committed computation; it is not a fresh execution grant.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvmProof {
    pub program_vkey: String,
    pub public_values: String,
    pub proof: String,
    pub verifier_hash: String,
    pub program_sha256: String,
}

// The network sends the SDK's externally tagged ZKMProof JSON. Only the
// Groth16 variant is admitted. Public-input strings are never trusted; the
// verifier recomputes them from the approved program key and expected bytes.
#[derive(Deserialize)]
enum NetworkProof {
    Groth16(Groth16Wire),
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Groth16Wire {
    public_inputs: Vec<String>,
    encoded_proof: String,
    raw_proof: String,
    groth16_vkey_hash: [u8; 32],
}

impl ZirenGroth16Verifier {
    pub fn evm_proof(&self, receipt: &ProofReceipt, expected: &[u8]) -> Result<EvmProof> {
        self.verify(&self.approved, receipt, expected)?;
        let bytes = proof_bytes(receipt)?;
        Ok(EvmProof {
            program_vkey: self.program_vkey_hash.clone(),
            public_values: format!("0x{}", hex::encode(expected)),
            proof: format!("0x{}", hex::encode(bytes)),
            verifier_hash: format!("0x{}", hex::encode(Sha256::digest(*GROTH16_VK_BYTES))),
            program_sha256: self.approved.program_sha256.clone(),
        })
    }

    /// `program_vkey_hash` is vk.bytes32() from the approved ELF build manifest.
    /// ProgramRef.verifying_key_sha256 commits to its decoded 32 bytes. The
    /// gateway approves the ELF/key mapping; a worker cannot choose this manifest.
    pub fn new(approved: ProgramRef, program_vkey_hash: &str) -> Result<Self> {
        let hash = hex::decode(
            program_vkey_hash
                .strip_prefix("0x")
                .unwrap_or(program_vkey_hash),
        )
        .map_err(|_| Error::InvalidContract)?;
        if hash.len() != 32
            || approved.program_sha256.len() != 64
            || hex::encode(Sha256::digest(&hash)) != approved.verifying_key_sha256
        {
            return Err(Error::InvalidContract);
        }
        Ok(Self {
            approved,
            program_vkey_hash: format!("0x{}", hex::encode(hash)),
        })
    }
}
impl ReceiptVerifier for ZirenGroth16Verifier {
    fn verify(&self, program: &ProgramRef, receipt: &ProofReceipt, expected: &[u8]) -> Result<()> {
        if program != &self.approved
            || receipt.encoded_receipt.len() > 1024 * 1024
            || expected.is_empty()
            || expected.len() > trusted_rail::rego::MAX_PUBLIC_BYTES
        {
            return Err(Error::Untrusted);
        }
        let bytes = proof_bytes(receipt)?;
        Groth16Verifier::verify(&bytes, expected, &self.program_vkey_hash, *GROTH16_VK_BYTES)
            .map_err(|_| Error::Untrusted)
    }
}

fn proof_bytes(receipt: &ProofReceipt) -> Result<Vec<u8>> {
    let NetworkProof::Groth16(wire) =
        serde_json::from_slice(&receipt.encoded_receipt).map_err(|_| Error::Untrusted)?;
    let key_hash: [u8; 32] = Sha256::digest(*GROTH16_VK_BYTES).into();
    if wire.groth16_vkey_hash != key_hash
        || wire.public_inputs.len() != 3
        || wire.encoded_proof.len() != 512
        || wire.raw_proof.len() > 64 * 1024
    {
        return Err(Error::Untrusted);
    }
    let proof = hex::decode(&wire.encoded_proof).map_err(|_| Error::Untrusted)?;
    Ok([key_hash[..4].to_vec(), proof].concat())
}

/// Verifies compressed proofs of the approved guests, and remembers which public
/// values it verified: one proof covers a whole run of decisions.
pub struct CompressedVerifier {
    keys: BTreeMap<String, Vec<u8>>,
    verified: Mutex<HashSet<[u8; 32]>>,
}
/// A forgotten run is verified again.
const REMEMBERED: usize = 4096;

// As the network returns it, and as zkm-verifier's `ZKMProof` is encoded: the variant's
// index, then its content. `Core` only keeps `Compressed` at index 1.
#[derive(Deserialize)]
enum NetworkCompressed {
    Compressed(Box<ZKMReduceProof<KoalaBearPoseidon2Compress>>),
}
#[derive(Serialize)]
#[allow(dead_code)]
enum VerifierProof<'a> {
    Core(()),
    Compressed(&'a ZKMReduceProof<KoalaBearPoseidon2Compress>),
}

impl CompressedVerifier {
    pub fn new(programs: &[Program]) -> Result<Self> {
        let mut keys = BTreeMap::new();
        for program in programs {
            let key = std::fs::read(&program.stark_vk_file).map_err(|_| Error::Unavailable)?;
            // A key of another guest would make every proof of this one look forged.
            if hex::encode(Sha256::digest(&key)) != program.stark_vk_sha256
                || keys
                    .insert(program.program_vkey_hash.clone(), key)
                    .is_some()
            {
                return Err(Error::InvalidContract);
            }
        }
        if keys.is_empty() {
            return Err(Error::InvalidContract);
        }
        Ok(Self {
            keys,
            verified: Mutex::default(),
        })
    }
}
impl trusted_rail_execution::ProofVerifier for CompressedVerifier {
    fn verify(&self, program: &str, public_values: &[u8], receipt: Option<&[u8]>) -> Outcome {
        let Some(key) = self.keys.get(program) else {
            return Outcome::UnknownProgram;
        };
        let mut run = Sha256::new();
        run.update(Sha256::digest(key));
        run.update(public_values);
        let run: [u8; 32] = run.finalize().into();
        let mut verified = self.verified.lock().unwrap_or_else(|e| e.into_inner());
        if verified.contains(&run) {
            return Outcome::Valid;
        }
        let Some(receipt) = receipt else {
            return Outcome::ReceiptNeeded;
        };
        let proof = serde_json::from_slice(receipt).ok().and_then(
            |NetworkCompressed::Compressed(proof)| {
                bincode::serialize(&VerifierProof::Compressed(&proof)).ok()
            },
        );
        match proof.map(|proof| StarkVerifier::verify(&proof, public_values, key)) {
            Some(Ok(())) => {
                if verified.len() >= REMEMBERED {
                    verified.clear();
                }
                verified.insert(run);
                Outcome::Valid
            }
            _ => Outcome::Invalid,
        }
    }
}
