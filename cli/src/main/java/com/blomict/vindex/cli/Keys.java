package com.blomict.vindex.cli;

import com.blomict.vindex.client.CheckpointPolicy;
import com.blomict.vindex.note.VerifierKey;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** The log and witness keys a command trusts. */
record Keys(List<VerifierKey> logKeys, List<VerifierKey> witnessKeys) {

  static Keys of(List<VerifierKey> logKeys, List<VerifierKey> witnessKeys) {
    return new Keys(List.copyOf(logKeys), List.copyOf(witnessKeys));
  }

  /** Parses lines of {@code log <vkey>} and {@code witness <vkey>}. */
  static Keys parse(byte[] file) {
    List<VerifierKey> logKeys = new ArrayList<>();
    List<VerifierKey> witnessKeys = new ArrayList<>();
    for (String line : new String(file, StandardCharsets.UTF_8).lines().toList()) {
      if (line.startsWith("log ")) {
        logKeys.add(VerifierKey.parse(line.substring(4)));
      } else if (line.startsWith("witness ")) {
        witnessKeys.add(VerifierKey.parse(line.substring(8)));
      } else if (!line.isBlank()) {
        throw new IllegalArgumentException("unexpected line in key file");
      }
    }
    return of(logKeys, witnessKeys);
  }

  CheckpointPolicy policy(String origin, int quorum) {
    CheckpointPolicy.Builder builder = CheckpointPolicy.builder(origin);
    logKeys.forEach(builder::logKey);
    witnessKeys.forEach(builder::witness);
    return builder.witnessQuorum(quorum).build();
  }
}
