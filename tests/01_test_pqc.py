from app.security.pqc import (
    generate_kem_keypair,
    kem_encapsulate,
    kem_decapsulate,
    generate_sig_keypair,
    sign_message,
    verify_signature,
)


def test_ml_kem_768_roundtrip():
    pk, sk = generate_kem_keypair()
    ct, ss_sender = kem_encapsulate(pk)
    ss_receiver = kem_decapsulate(sk, ct)
    assert ss_sender == ss_receiver
    assert len(ss_sender) == 32


def test_ml_dsa_44_sign_and_verify():
    pk, sk = generate_sig_keypair()
    msg = b"ip-score-api:pqc-token-payload"
    sig = sign_message(sk, msg)
    assert verify_signature(pk, msg, sig) is True
    assert verify_signature(pk, b"tampered-payload", sig) is False
