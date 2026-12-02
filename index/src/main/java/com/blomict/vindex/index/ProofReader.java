package com.blomict.vindex.index;

import com.blomict.vindex.merkle.Hash;
import java.util.Arrays;

/** Reads the fields of a binary MPT proof, rejecting anything malformed or truncated. */
final class ProofReader {

  private final byte[] data;
  private int offset;

  ProofReader(byte[] data) {
    this.data = data;
  }

  boolean hasMore() {
    return offset < data.length;
  }

  /**
   * Reads an unsigned LEB128 varint in its minimal encoding: at most 10 bytes, no trailing zero
   * continuation byte, and no bits beyond 64.
   */
  long uvarint() {
    long value = 0;
    for (int shift = 0; ; shift += 7) {
      if (offset >= data.length) {
        throw malformed("proof ends inside a varint");
      }
      int b = data[offset++] & 0xff;
      // The tenth byte holds bit 63 only, and must end the varint.
      if (shift == 63 && b > 1) {
        throw malformed("proof varint exceeds 64 bits");
      }
      value |= (long) (b & 0x7f) << shift;
      if ((b & 0x80) == 0) {
        if (b == 0 && shift > 0) {
          throw malformed("proof varint is not minimally encoded");
        }
        return value;
      }
    }
  }

  /** Reads a uvarint length followed by that many bytes. */
  byte[] lengthPrefixed() {
    long length = uvarint();
    // A varint above 2^63 - 1 reads as negative; it is as truncated as any other huge length.
    if (length < 0 || length > data.length - offset) {
      throw malformed("proof ends inside a length-prefixed field");
    }
    byte[] bytes = Arrays.copyOfRange(data, offset, offset + (int) length);
    offset += (int) length;
    return bytes;
  }

  Hash hash() {
    if (data.length - offset < Hash.SIZE) {
      throw malformed("proof ends inside a sibling hash");
    }
    Hash hash = Hash.of(Arrays.copyOfRange(data, offset, offset + Hash.SIZE));
    offset += Hash.SIZE;
    return hash;
  }

  private static IndexVerificationException malformed(String message) {
    return new IndexVerificationException(message);
  }
}
