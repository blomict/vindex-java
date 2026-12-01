package com.blomict.vindex.note;

import java.util.OptionalLong;

/**
 * A signature that verified against a trusted key.
 *
 * @param key the trusted key that made the signature
 * @param timestamp for cosignatures, the POSIX time in seconds at which the cosigner signed, from 0
 *     to 2<sup>63</sup>&nbsp;&minus;&nbsp;1; empty for Ed25519 log signatures, which carry none
 */
public record VerifiedSignature(VerifierKey key, OptionalLong timestamp) {}
