package com.blomict.vindex.auditor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.blomict.vindex.auditor.AuditException.Reason;
import com.blomict.vindex.auditor.AuditLogs.Expectation;
import com.blomict.vindex.index.CanonicalKey;
import com.blomict.vindex.index.IndexState;
import com.blomict.vindex.index.PrefixTree;
import com.blomict.vindex.tiles.TileReader;
import com.blomict.vindex.tiles.TiledTree;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

class IndexAuditorTest {

  private static final MapFunction FIELDS = new WhitespaceFields();

  private static IndexAuditor auditor() {
    return IndexAuditor.create(AuditLogs.INPUT_ORIGIN, 0, FIELDS);
  }

  private static IndexState state(String log, int index) throws IOException {
    return IndexState.parse(AuditLogs.states(log).get(index));
  }

  static List<Expectation> expectations() {
    return AuditLogs.expectations();
  }

  /** The Go generator's honest indexes pass, and each false one fails at the expected state. */
  @ParameterizedTest
  @MethodSource("expectations")
  void reproducesTheReferenceIndexAndCatchesEveryLie(Expectation expected) throws IOException {
    IndexAuditor auditor = IndexAuditor.create(AuditLogs.INPUT_ORIGIN, expected.from(), FIELDS);
    TiledTree output = AuditLogs.output(expected.log());
    long states = output.checkpoint().size();
    if (expected.reason() == null) {
      assertEquals(states, auditor.audit(output, AuditLogs.input()));
      IndexState last = state(expected.log(), (int) states - 1);
      assertEquals(last.inputSize(), auditor.inputSize());
      assertEquals(last.mptRoot(), auditor.mptRoot());
      assertEquals(0, auditor.audit(output, AuditLogs.input()), "nothing new to audit");
      return;
    }
    AuditException e =
        assertThrows(AuditException.class, () -> auditor.audit(output, AuditLogs.input()));
    assertEquals(expected.reason(), e.reason());
    assertEquals(expected.rejectedState(), e.stateIndex());
    assertTrue(String.valueOf(e.getMessage()).startsWith("state " + e.stateIndex() + " "));
    // The auditor stays at the last true state.
    assertEquals(expected.rejectedState(), auditor.auditedStates());
    IndexState lastTrue = state("honest", (int) expected.rejectedState() - 1);
    assertEquals(lastTrue.inputSize(), auditor.inputSize());
    assertEquals(lastTrue.mptRoot(), auditor.mptRoot());
  }

  @Test
  void reportsEachAcceptedState() throws IOException {
    List<AuditedState> accepted = new ArrayList<>();
    IndexAuditor auditor = auditor();
    auditor.audit(AuditLogs.output("honest"), AuditLogs.input(), accepted::add);
    assertEquals(4, accepted.size());
    for (int i = 0; i < 4; i++) {
      assertEquals(i, accepted.get(i).index());
      assertEquals(state("honest", i), accepted.get(i).state());
    }
    assertEquals(0, accepted.get(0).keyCount());
    assertEquals(auditor.keyCount(), accepted.get(3).keyCount());
    assertTrue(accepted.get(1).keyCount() < accepted.get(3).keyCount());
  }

  @Test
  void startsEmpty() {
    IndexAuditor auditor = IndexAuditor.create(AuditLogs.INPUT_ORIGIN, 500, FIELDS);
    assertEquals(0, auditor.auditedStates());
    assertEquals(500, auditor.inputSize());
    assertEquals(PrefixTree.EMPTY_ROOT, auditor.mptRoot());
    assertEquals(0, auditor.keyCount());
    assertThrows(
        IllegalArgumentException.class,
        () -> IndexAuditor.create(AuditLogs.INPUT_ORIGIN, -1, FIELDS));
  }

  @Test
  void waitsForANewerInputCheckpointAndThenContinues() throws IOException {
    IndexAuditor auditor = auditor();
    TiledTree output = AuditLogs.output("honest");
    // States cover 0, 700, 1500 and 3000 entries; the input checkpoint has 1000.
    assertEquals(2, auditor.audit(output, AuditLogs.input("input-checkpoint-1000")));
    assertEquals(700, auditor.inputSize());
    assertEquals(2, auditor.audit(output, AuditLogs.input()));
    assertEquals(4, auditor.auditedStates());
    assertEquals(state("honest", 3).mptRoot(), auditor.mptRoot());
  }

  @Test
  void continuesAsTheOutputLogGrows() throws IOException {
    IndexAuditor auditor = auditor();
    List<byte[]> states = AuditLogs.states("honest");
    TiledTree input = AuditLogs.input();
    IndexAuditor.Entries entries = new IndexAuditor.Entries(input);
    for (int i = 0; i < states.size(); i++) {
      assertNotNull(auditor.auditState(i, states.get(i), input, entries));
      assertEquals(state("honest", i).mptRoot(), auditor.mptRoot());
    }
    // The same state again adds nothing and is still true.
    assertNotNull(auditor.auditState(4, states.get(3), input, entries));
  }

  @Test
  void detectsAnInputLogThatForked() throws IOException {
    IndexAuditor auditor = auditor();
    TiledTree output = AuditLogs.output("honest");
    auditor.audit(output, AuditLogs.input("input-checkpoint-1000"));
    TiledTree forked = AuditLogs.input("input-checkpoint-forked");
    AuditException e = assertThrows(AuditException.class, () -> auditor.audit(output, forked));
    assertEquals(Reason.INPUT_LOG_FORKED, e.reason());
    assertEquals(2, e.stateIndex());
    assertEquals(2, auditor.auditedStates());
  }

  @Test
  void detectsAnOutputLogThatForked() throws IOException {
    IndexAuditor auditor = auditor();
    auditor.audit(AuditLogs.output("honest"), AuditLogs.input());
    // Same origin and keys, different history: an operator showing auditors two views.
    AuditException e =
        assertThrows(
            AuditException.class,
            () -> auditor.audit(AuditLogs.output("dropped-entry"), AuditLogs.input()));
    assertEquals(Reason.OUTPUT_LOG_FORKED, e.reason());
    assertEquals(4, e.stateIndex());
  }

  @Test
  void rejectsLogsItIsNotAuditing() throws IOException {
    IndexAuditor auditor = auditor();
    TiledTree output = AuditLogs.output("honest");
    assertThrows(IllegalArgumentException.class, () -> auditor.audit(output, output));
    auditor.audit(output, AuditLogs.input());
    TiledTree input = AuditLogs.input();
    assertThrows(IllegalArgumentException.class, () -> auditor.audit(input, input));
  }

  @Test
  void rollsBackAFalseStateExactly() throws IOException {
    IndexAuditor auditor = auditor();
    assertThrows(
        AuditException.class,
        () -> auditor.audit(AuditLogs.output("dropped-entry"), AuditLogs.input()));
    assertEquals(3, auditor.auditedStates());
    // From the rolled-back state, the true state 3 is accepted.
    TiledTree input = AuditLogs.input();
    assertNotNull(
        auditor.auditState(
            3, AuditLogs.states("honest").get(3), input, new IndexAuditor.Entries(input)));
    assertEquals(state("honest", 3).mptRoot(), auditor.mptRoot());
  }

  @Test
  void rollsBackWhenTheInputLogCannotBeRead() throws IOException {
    AtomicBoolean fail = new AtomicBoolean(true);
    TileReader input = AuditLogs.reader("input");
    TileReader flaky =
        tile -> {
          if (tile.path().startsWith("tile/entries/010") && fail.getAndSet(false)) {
            throw new IOException("connection reset");
          }
          return input.read(tile);
        };
    TiledTree tree = TiledTree.of(AuditLogs.input().checkpoint(), flaky);
    IndexAuditor auditor = auditor();
    TiledTree output = AuditLogs.output("honest");
    assertThrows(IOException.class, () -> auditor.audit(output, tree));
    assertEquals(3, auditor.auditedStates());
    int keys = auditor.keyCount();
    assertEquals(1, auditor.audit(output, tree));
    assertEquals(state("honest", 3).mptRoot(), auditor.mptRoot());
    assertTrue(auditor.keyCount() > keys);
  }

  @Test
  void rejectsMalformedAndInconsistentStates() throws IOException {
    TiledTree input = AuditLogs.input();
    String good = new String(AuditLogs.states("honest").get(1), StandardCharsets.US_ASCII);
    List<String> bad = new ArrayList<>();
    List<Reason> reasons = new ArrayList<>();
    bad.add("garbage\n");
    reasons.add(Reason.MALFORMED_STATE);
    bad.add(good.replace("example.com/audit-input", "example.com/other-input"));
    reasons.add(Reason.INPUT_ORIGIN_MISMATCH);
    bad.add(good.replace("from 0\n", "from 1\n"));
    reasons.add(Reason.START_MISMATCH);
    for (int i = 0; i < bad.size(); i++) {
      IndexAuditor auditor = auditor();
      byte[] entry = bad.get(i).getBytes(StandardCharsets.US_ASCII);
      AuditException e =
          assertThrows(
              AuditException.class,
              () -> auditor.auditState(7, entry, input, new IndexAuditor.Entries(input)));
      assertEquals(reasons.get(i), e.reason(), bad.get(i));
      assertEquals(7, e.stateIndex());
      assertEquals(0, auditor.inputSize());
    }
  }

  @Test
  void rejectsAStateThatCoversLessThanTheOneBefore() throws IOException {
    IndexAuditor auditor = auditor();
    TiledTree input = AuditLogs.input();
    IndexAuditor.Entries entries = new IndexAuditor.Entries(input);
    List<byte[]> states = AuditLogs.states("honest");
    assertNotNull(auditor.auditState(0, states.get(2), input, entries));
    AuditException e =
        assertThrows(
            AuditException.class, () -> auditor.auditState(1, states.get(1), input, entries));
    assertEquals(Reason.INPUT_SIZE_DECREASED, e.reason());
    assertEquals(1500, auditor.inputSize());
  }

  @Test
  void leavesAStateBeyondTheInputCheckpointForLater() throws IOException {
    IndexAuditor auditor = auditor();
    TiledTree input = AuditLogs.input("input-checkpoint-1000");
    byte[] state = AuditLogs.states("honest").get(2);
    assertNull(auditor.auditState(0, state, input, new IndexAuditor.Entries(input)));
    assertEquals(0, auditor.inputSize());
    assertEquals(0, auditor.keyCount());
  }

  @Test
  void discardsDuplicateKeysFromTheMappingFunction() throws IOException {
    MapFunction twice =
        entry -> {
          List<String> keys = new ArrayList<>(FIELDS.keys(entry));
          keys.addAll(FIELDS.keys(entry));
          return keys;
        };
    IndexAuditor auditor = IndexAuditor.create(AuditLogs.INPUT_ORIGIN, 0, twice);
    assertEquals(4, auditor.audit(AuditLogs.output("honest"), AuditLogs.input()));
  }

  @Test
  void aDifferentMappingFunctionDisagreesWithTheIndex() throws IOException {
    // Splitting at ASCII spaces only: the kind of shortcut an independent auditor exists to catch.
    MapFunction asciiSpaces =
        entry -> {
          List<String> keys = new ArrayList<>();
          for (String field : new String(entry, StandardCharsets.ISO_8859_1).split(" ", -1)) {
            if (CanonicalKey.isValid(field)) {
              keys.add(field);
            }
          }
          return keys;
        };
    IndexAuditor auditor = IndexAuditor.create(AuditLogs.INPUT_ORIGIN, 0, asciiSpaces);
    AuditException e =
        assertThrows(
            AuditException.class,
            () -> auditor.audit(AuditLogs.output("honest"), AuditLogs.input()));
    assertEquals(Reason.MPT_ROOT_MISMATCH, e.reason());
    assertEquals(1, e.stateIndex());
  }

  @Test
  void rejectsAMappingFunctionThatReturnsNonCanonicalKeys() throws IOException {
    IndexAuditor auditor = IndexAuditor.create(AuditLogs.INPUT_ORIGIN, 0, entry -> List.of("a b"));
    IllegalStateException e =
        assertThrows(
            IllegalStateException.class,
            () -> auditor.audit(AuditLogs.output("honest"), AuditLogs.input()));
    assertEquals(
        "the mapping function returned a key that is not canonical for input entry 0",
        e.getMessage());
    assertEquals(1, auditor.auditedStates());
    assertEquals(0, auditor.keyCount());
  }
}
