package com.blomict.vindex.index;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.blomict.vindex.client.CheckpointPolicy;
import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.note.VerifierKey;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * Checks the Java verifier against responses verified by the Go reference client, including every
 * single-bit mutation of selected responses: Java must accept and reject exactly what Go does.
 */
class GoVindexVectorsTest {

  /** One case of go-vindex-vectors.txt: its header and its fields. */
  record Case(List<String> header, Map<String, String> fields, List<String> matches) {
    String field(String name) {
      return Objects.requireNonNull(fields.get(name), name);
    }

    byte[] body() {
      return Base64.getDecoder().decode(field("body"));
    }
  }

  static final Map<String, String> CONFIG = new HashMap<>();
  static final List<Case> CASES = load();

  static IndexVerifier verifier() {
    CheckpointPolicy policy =
        CheckpointPolicy.builder(config("output-origin"))
            .logKey(VerifierKey.parse(config("log-key")))
            .witness(VerifierKey.parse(config("witness-key")))
            .witnessQuorum(1)
            .build();
    return IndexVerifier.create(policy, config("input-origin"));
  }

  static String config(String name) {
    return Objects.requireNonNull(CONFIG.get(name), name);
  }

  @Test
  void verifiesEveryKeysResponseAsGoDoes() {
    IndexVerifier verifier = verifier();
    int count = 0;
    for (Case c : cases("keys")) {
      String scenario = c.header().get(1);
      LookupMode mode = c.header().get(2).equals("key") ? LookupMode.KEY : LookupMode.PREFIX;
      String target = c.header().get(3);
      KeyLookup lookup = verifier.verifyKeys(c.body(), target, mode);
      IndexState s = lookup.state();
      String state =
          s.from()
              + " "
              + s.inputSize()
              + " "
              + s.inputRoot()
              + " "
              + s.mptRoot()
              + " "
              + lookup.outputCheckpoint().size();
      String where = scenario + " " + mode + " " + target;
      assertEquals(c.field("state"), state, where);
      assertEquals(
          c.matches(),
          lookup.matches().stream().map(m -> m.key() + " " + m.valueRoot()).toList(),
          where);
      count++;
    }
    assertEquals(107, count);
  }

  @Test
  void verifiesEveryValuesPageAsGoDoes() {
    IndexVerifier verifier = verifier();
    int count = 0;
    for (Case c : cases("values")) {
      String[] params = c.field("params").split(" ", -1);
      ValuesPage page =
          verifier.verifyValues(
              c.body(), hash(params[0]), Long.parseLong(params[1]), Long.parseLong(params[2]));
      String indices =
          page.entryIndices().stream().map(String::valueOf).collect(Collectors.joining(","));
      assertEquals(c.field("page"), page.preceding() + " " + indices);
      if (page.hasOlder()) {
        assertEquals(c.field("next"), page.nextBefore() + " " + page.olderRoot());
      } else {
        assertEquals(null, c.fields().get("next"));
      }
      count++;
    }
    assertEquals(131, count);
  }

  @Test
  void rejectsExactlyTheMutatedKeysResponsesGoRejects() {
    IndexVerifier verifier = verifier();
    List<Case> mutations = cases("keys-mutations");
    assertEquals(4, mutations.size());
    for (Case c : mutations) {
      LookupMode mode = c.header().get(2).equals("key") ? LookupMode.KEY : LookupMode.PREFIX;
      String target = c.header().get(3);
      String verdicts =
          mutate(
              c.body(),
              body -> {
                verifier.verifyKeys(body, target, mode);
              });
      assertEquals(c.field("verdicts"), verdicts, mode + " " + target);
    }
  }

  @Test
  void rejectsExactlyTheMutatedValuesPagesGoRejects() {
    IndexVerifier verifier = verifier();
    List<Case> mutations = cases("values-mutations");
    assertEquals(1, mutations.size());
    Case c = mutations.get(0);
    String[] params = c.field("params").split(" ", -1);
    String verdicts =
        mutate(
            c.body(),
            body -> {
              verifier.verifyValues(
                  body, hash(params[0]), Long.parseLong(params[1]), Long.parseLong(params[2]));
            });
    assertEquals(c.field("verdicts"), verdicts);
  }

  /**
   * Flips bit (i mod 8) of each byte i, and records 'o' if the verifier accepts the result and 'x'
   * if it throws IndexVerificationException. Any other exception fails the test: malformed input
   * must never crash the parser.
   */
  private static String mutate(byte[] body, Verification check) {
    StringBuilder verdicts = new StringBuilder();
    for (int i = 0; i < body.length; i++) {
      byte[] mutated = body.clone();
      mutated[i] ^= (byte) (1 << (i % 8));
      try {
        check.run(mutated);
        verdicts.append('o');
      } catch (IndexVerificationException e) {
        verdicts.append('x');
      }
    }
    return verdicts.toString();
  }

  @FunctionalInterface
  private interface Verification {
    void run(byte[] body);
  }

  static List<Case> cases(String kind) {
    return CASES.stream().filter(c -> c.header().get(0).equals(kind)).toList();
  }

  static Hash hash(String base64) {
    return Hash.of(Base64.getDecoder().decode(base64));
  }

  private static List<Case> load() {
    String text;
    try (InputStream in =
        Objects.requireNonNull(
            GoVindexVectorsTest.class.getResourceAsStream("go-vindex-vectors.txt"))) {
      text = new String(in.readAllBytes(), StandardCharsets.UTF_8);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    List<Case> cases = new ArrayList<>();
    List<String> header = List.of();
    Map<String, String> fields = new HashMap<>();
    List<String> matches = new ArrayList<>();
    for (String line : text.lines().toList()) {
      if (line.isEmpty() || line.startsWith("#")) {
        continue;
      }
      int space = line.indexOf(' ');
      String keyword = space < 0 ? line : line.substring(0, space);
      String value = space < 0 ? "" : line.substring(space + 1);
      switch (keyword) {
        case "config" -> {
          int s = value.indexOf(' ');
          CONFIG.put(value.substring(0, s), value.substring(s + 1));
        }
        case "case" -> {
          header = List.of(value.split(" ", -1));
          fields = new HashMap<>();
          matches = new ArrayList<>();
        }
        case "match" -> matches.add(value);
        case "end" -> cases.add(new Case(header, fields, List.copyOf(matches)));
        default -> fields.put(keyword, value);
      }
    }
    return cases;
  }
}
