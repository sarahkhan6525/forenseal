"""Make weakened copies of forenseal.spthy, each missing one protection.

Tamarin should find an attack on every one; that shows the real proofs aren't vacuous.
"""
import re
from pathlib import Path

base = Path(__file__).with_name("forenseal.spthy").read_text()
out = Path(__file__).with_name("variants")
out.mkdir(exist_ok=True)

ATTACKS = {
    "fork": """
// Expected to be VERIFIED in this weakened variant: an attack exists.
lemma attack_fork_sealed:
  exists-trace
  "Ex p i prev f t1 t2 n1 n2 #v1 #v2.
       VerifiedStep(p, i, prev, <'TRANSFER', i, prev, f, t1, n1>) @ v1
     & VerifiedStep(p, i, prev, <'TRANSFER', i, prev, f, t2, n2>) @ v2
     & not (t1 = t2)
     & not (Ex h #r. RevealHandler(h) @ r)"
""",
    "forge": """
// Expected to be VERIFIED in this weakened variant: a record is accepted although
// fewer than two uncompromised attestors approved it.
lemma attack_record_without_two_honest_approvals:
  exists-trace
  "Ex p b #v #c1 #c2. Verified(p, b) @ v & CompromiseAtt('1', p) @ c1 & CompromiseAtt('2', p) @ c2
     & not (Ex h #r. RevealHandler(h) @ r)
     & not (Ex a1 a2 #x #y. Approve(a1, p, b) @ x & Approve(a2, p, b) @ y & not (a1 = a2)
              & not (Ex #c. CompromiseAtt(a1, p) @ c) & not (Ex #c. CompromiseAtt(a2, p) @ c))"
""",
    "consent": """
// Expected to be VERIFIED in this weakened variant: a handover is accepted that the
// (uncompromised) sender never signed.
lemma attack_handover_without_sender_consent:
  exists-trace
  "Ex p b f t #v. VerifiedTransfer(p, b, f, t) @ v
     & not (Ex h #r. RevealHandler(h) @ r)
     & not (Ex #x. Consent(f, b) @ x)"
""",
}


def with_attacks(text, names):
    head = text.split("// ============================================================ lemmas", 1)[0]
    return head + "// ============================================================ lemmas" + "".join(ATTACKS[n] for n in names) + "\nend\n"


def only(text, keep):
    """Keep only the named lemmas (plus everything before the lemma section)."""
    head, lemmas = text.split("// ============================================================ lemmas", 1)
    blocks = re.split(r"(?=\nlemma )", lemmas)
    kept = [b for b in blocks if any(f"lemma {k}:" in b for k in keep)]
    return head + "// ============================================================ lemmas" + "".join(kept) + "\nend\n"

# V1: two attestors may be compromised in the same period (f = 2 > what 3-of-4 tolerates)
v1 = base.replace('''restriction AtMostOneCompromisedAttestorPerPeriod:
  "All a b p #i #j. CompromiseAtt(a, p) @ i & CompromiseAtt(b, p) @ j ==> a = b"''',
'''restriction AtMostTwoCompromisedAttestorsPerPeriod:
  "All a b c p #i #j #k. CompromiseAtt(a, p) @ i & CompromiseAtt(b, p) @ j & CompromiseAtt(c, p) @ k
     ==> a = b | a = c | b = c"''')
v1 = v1.replace("theory Forenseal", "theory Forenseal_V1_two_compromised")
(out / "v1_two_compromised.spthy").write_text(with_attacks(v1, ["fork", "forge"]))

# V2: no vote lock (an attestor may approve two different next steps)
v2 = base.replace('''restriction VoteLock:
  "All a fk b1 b2 #i #j. Vote(a, fk, b1) @ i & Vote(a, fk, b2) @ j ==> b1 = b2"''', "")
v2 = v2.replace("theory Forenseal", "theory Forenseal_V2_no_vote_lock")
(out / "v2_no_vote_lock.spthy").write_text(with_attacks(v2, ["fork"]))

# V3: attestors do not check the sender's signature on a handover
v3 = base.replace("--[ Eq(verify(sf, body, pkf), true), Eq(verify(st, body, pkt), true), Neq(frm, to), UseShare(a, p),",
                  "--[ Eq(verify(st, body, pkt), true), Neq(frm, to), UseShare(a, p),")
v3 = v3.replace("theory Forenseal", "theory Forenseal_V3_no_sender_check")
(out / "v3_no_sender_check.spthy").write_text(with_attacks(v3, ["consent"]))
print("variants written to", out)
