package com.blomict.vindex.merkle;

import com.blomict.vindex.merkle.Verification.Invalid;
import com.blomict.vindex.merkle.Verification.Reason;
import com.blomict.vindex.merkle.Verification.Valid;
import java.util.List;

/**
 * Verifies RFC 6962 inclusion and consistency proofs, following RFC 9162 §2.1.3.2 and §2.1.4.2.
 *
 * <p>Tree sizes and indices are unsigned 64-bit values carried in a {@code long}. All proof
 * contents are treated as untrusted: verification never throws on bad input, it returns {@link
 * Invalid} with the reason.
 */
public final class ProofVerifier {

  /**
   * An inclusion proof for a tree of at most 2^64 - 1 leaves has at most 64 hashes. Longer proofs
   * are rejected before any hashing, so oversized input costs nothing.
   */
  static final int MAX_INCLUSION_PROOF_SIZE = 64;

  /**
   * Each consistency-proof hash after the first consumes at least one bit of the 64-bit tree size,
   * so a valid proof has at most 65 hashes.
   */
  static final int MAX_CONSISTENCY_PROOF_SIZE = 65;

  private static final Verification VALID = new Valid();

  private ProofVerifier() {}

  /**
   * Verifies that a leaf is included at {@code index} in the tree with the given root.
   *
   * @param leafHash the leaf hash
   * @param index the leaf index, unsigned
   * @param treeSize the tree size, unsigned
   * @param proof the audit path, from the leaf's sibling upward
   * @param root the expected root hash
   * @return {@link Valid} or {@link Invalid} with the reason
   */
  public static Verification verifyInclusion(
      Hash leafHash, long index, long treeSize, List<Hash> proof, Hash root) {
    if (Long.compareUnsigned(index, treeSize) >= 0) {
      return invalid(Reason.INDEX_OUT_OF_RANGE);
    }
    if (proof.size() > MAX_INCLUSION_PROOF_SIZE) {
      return invalid(Reason.PROOF_TOO_LONG);
    }
    long fn = index;
    long sn = treeSize - 1;
    Hash r = leafHash;
    for (Hash p : proof) {
      if (sn == 0) {
        return invalid(Reason.PROOF_TOO_LONG);
      }
      if ((fn & 1) == 1 || fn == sn) {
        r = Rfc6962.nodeHash(p, r);
        // RFC 9162: shift until LSB(fn) is set "or fn is 0". The fn == 0 exit is unreachable here
        // (the loop only runs when fn == sn, and sn != 0 was checked above); it is kept so the
        // code mirrors the RFC line for line.
        while ((fn & 1) == 0 && fn != 0) {
          fn >>>= 1;
          sn >>>= 1;
        }
      } else {
        r = Rfc6962.nodeHash(r, p);
      }
      fn >>>= 1;
      sn >>>= 1;
    }
    if (sn != 0) {
      return invalid(Reason.PROOF_TOO_SHORT);
    }
    return r.equals(root) ? VALID : invalid(Reason.ROOT_MISMATCH);
  }

  /**
   * Verifies that the tree of {@code oldSize} leaves is a prefix of the tree of {@code newSize}
   * leaves.
   *
   * <p>An empty tree is a prefix of every tree, so {@code oldSize == 0} requires an empty proof and
   * {@code oldRoot} equal to {@link Rfc6962#EMPTY_ROOT}. Equal sizes require an empty proof and
   * equal roots.
   *
   * @param oldSize the earlier tree size, unsigned
   * @param newSize the later tree size, unsigned
   * @param proof the consistency proof
   * @param oldRoot the earlier root hash
   * @param newRoot the later root hash
   * @return {@link Valid} or {@link Invalid} with the reason
   */
  public static Verification verifyConsistency(
      long oldSize, long newSize, List<Hash> proof, Hash oldRoot, Hash newRoot) {
    if (Long.compareUnsigned(oldSize, newSize) > 0) {
      return invalid(Reason.OLD_SIZE_EXCEEDS_NEW_SIZE);
    }
    if (oldSize == 0 || oldSize == newSize) {
      if (!proof.isEmpty()) {
        return invalid(Reason.PROOF_NOT_EMPTY);
      }
      Hash expectedOld = oldSize == 0 ? Rfc6962.EMPTY_ROOT : newRoot;
      return oldRoot.equals(expectedOld) ? VALID : invalid(Reason.ROOT_MISMATCH);
    }
    if (proof.isEmpty()) {
      return invalid(Reason.PROOF_TOO_SHORT);
    }
    if (proof.size() > MAX_CONSISTENCY_PROOF_SIZE) {
      return invalid(Reason.PROOF_TOO_LONG);
    }

    // If the old tree is a complete subtree, its root is the implicit first proof element.
    int start = 0;
    Hash first = proof.get(0);
    if (Long.bitCount(oldSize) == 1) {
      first = oldRoot;
    } else {
      start = 1;
    }
    long fn = oldSize - 1;
    long sn = newSize - 1;
    while ((fn & 1) == 1) {
      fn >>>= 1;
      sn >>>= 1;
    }
    Hash fr = first;
    Hash sr = first;
    for (int i = start; i < proof.size(); i++) {
      Hash c = proof.get(i);
      if (sn == 0) {
        return invalid(Reason.PROOF_TOO_LONG);
      }
      if ((fn & 1) == 1 || fn == sn) {
        fr = Rfc6962.nodeHash(c, fr);
        sr = Rfc6962.nodeHash(c, sr);
        // As in verifyInclusion, the fn == 0 exit mirrors the RFC but cannot be reached.
        while ((fn & 1) == 0 && fn != 0) {
          fn >>>= 1;
          sn >>>= 1;
        }
      } else {
        sr = Rfc6962.nodeHash(sr, c);
      }
      fn >>>= 1;
      sn >>>= 1;
    }
    if (sn != 0) {
      return invalid(Reason.PROOF_TOO_SHORT);
    }
    return fr.equals(oldRoot) && sr.equals(newRoot) ? VALID : invalid(Reason.ROOT_MISMATCH);
  }

  private static Verification invalid(Reason reason) {
    return new Invalid(reason);
  }
}
