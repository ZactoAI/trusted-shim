#![cfg(feature = "ziren")]
use sha2::{Digest, Sha256};
use trusted_shim::{contracts::ProofKind, proof::*, ziren::ZirenGroth16Verifier};

#[test]
fn real_crypto_verifier_rejects_forged_proofs_and_substituted_programs() {
    let key = [1u8; 32];
    let program = ProgramRef {
        kind: ProofKind::PolicyEvaluation,
        program_sha256: "1".repeat(64),
        verifying_key_sha256: hex::encode(Sha256::digest(key)),
    };
    assert!(ZirenGroth16Verifier::new(program.clone(), &hex::encode([2u8; 32])).is_err());
    let verifier = ZirenGroth16Verifier::new(program.clone(), &hex::encode(key)).unwrap();
    let hash: [u8; 32] = Sha256::digest(*zkm_verifier::GROTH16_VK_BYTES).into();
    let forged = serde_json::json!({"Groth16":{"public_inputs":["0","0","0"],"encoded_proof":"00".repeat(256),"raw_proof":"","groth16_vkey_hash":hash}});
    let receipt = ProofReceipt {
        job_id: "job".into(),
        encoded_receipt: serde_json::to_vec(&forged).unwrap(),
    };
    assert!(verifier.verify(&program, &receipt, b"expected").is_err());
    let mut other = program.clone();
    other.kind = ProofKind::RemoteAttestation;
    assert!(verifier.verify(&other, &receipt, b"expected").is_err());
    let malformed = ProofReceipt {
        job_id: "job".into(),
        encoded_receipt: b"{\"Core\":[]}".to_vec(),
    };
    assert!(verifier.verify(&program, &malformed, b"expected").is_err());
}

/// A real compressed proof by the policy guest, from the proof network. It also fails
/// when the locked Ziren cannot check the guest's proofs.
#[test]
fn a_real_compressed_proof_verifies() {
    use trusted_rail_execution::{Outcome, ProofVerifier};
    use trusted_shim::{openshell::proofs::Program, ziren::CompressedVerifier};
    let fixture = |name: &str| {
        std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/policy-proof"
        ))
        .join(name)
    };
    let read = |name: &str| std::fs::read(fixture(name)).unwrap();
    let (proof, values) = (read("proof.json"), read("public_values.bin"));
    let program = Program {
        program_vkey_hash: "0x00002bd291e1e44ef80b30de26c22d06514faf27df2c2520b7fbb4a5c3842ef8"
            .into(),
        stark_vk_sha256: "4aa6c5f3d58d47240f61e33d466f8a9fed2dc8c87b575ed4fc055abfd585cde5".into(),
        stark_vk_file: fixture("vk.bin"),
    };
    let name = program.program_vkey_hash.as_str();
    let verifier = CompressedVerifier::new(std::slice::from_ref(&program)).unwrap();
    let verify = |values: &[u8], proof: Option<&[u8]>| verifier.verify(name, values, proof);

    let mut other = values.clone();
    *other.last_mut().unwrap() ^= 1;
    let mut forged: serde_json::Value = serde_json::from_slice(&proof).unwrap();
    forged["Compressed"]["proof"]["public_values"][40] = 1.into();
    let forged = serde_json::to_vec(&forged).unwrap();
    assert_eq!(verify(&values, None), Outcome::ReceiptNeeded);
    assert_eq!(verify(&values, Some(&forged)), Outcome::Invalid);
    assert_eq!(verify(&values, Some(b"{}")), Outcome::Invalid);
    assert_eq!(verify(&other, Some(&proof)), Outcome::Invalid);
    let started = std::time::Instant::now();
    assert_eq!(verify(&values, Some(&proof)), Outcome::Valid);
    println!("TIMING {:?}", started.elapsed());
    assert_eq!(verify(&values, None), Outcome::Valid);
    assert_eq!(verify(&other, None), Outcome::ReceiptNeeded);
    assert_eq!(
        verifier.verify("0xnewer", &values, Some(&proof)),
        Outcome::UnknownProgram
    );

    let mut mixed_up = program.clone();
    mixed_up.stark_vk_sha256 = "00".repeat(32);
    assert!(CompressedVerifier::new(&[mixed_up]).is_err());
    assert!(CompressedVerifier::new(&[]).is_err());
}
