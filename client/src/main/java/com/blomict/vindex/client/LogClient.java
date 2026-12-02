package com.blomict.vindex.client;

import com.blomict.vindex.merkle.Verification;
import com.blomict.vindex.note.Checkpoint;
import com.blomict.vindex.tiles.TiledTree;
import java.io.IOException;

/**
 * A client for one tiled transparency log: fetches checkpoints that satisfy a {@link
 * CheckpointPolicy}, and opens the log's tree at a checkpoint to verify entries and consistency.
 *
 * <p>Instances are immutable and safe to share between threads.
 */
public final class LogClient {

  private final CheckpointPolicy policy;
  private final HttpTileReader reader;

  private LogClient(CheckpointPolicy policy, HttpTileReader reader) {
    this.policy = policy;
    this.reader = reader;
  }

  /**
   * Creates a client.
   *
   * @param policy which checkpoints to accept
   * @param reader where to read the log from
   * @return the client
   */
  public static LogClient create(CheckpointPolicy policy, HttpTileReader reader) {
    return new LogClient(policy, reader);
  }

  /**
   * Fetches and verifies the log's latest checkpoint.
   *
   * @return the checkpoint
   * @throws IOException if it cannot be read
   * @throws com.blomict.vindex.note.MalformedNoteException if it is malformed
   * @throws com.blomict.vindex.note.NoteVerificationException if its signatures do not verify
   * @throws CheckpointRejectedException if it does not satisfy the policy
   */
  public Checkpoint fetchCheckpoint() throws IOException {
    return policy.verify(reader.readCheckpoint());
  }

  /**
   * Fetches the latest checkpoint and checks that the log only appended entries since {@code
   * previous}.
   *
   * @param previous a checkpoint accepted earlier
   * @return the latest checkpoint
   * @throws IOException if a checkpoint or tile cannot be read
   * @throws CheckpointRejectedException if the latest checkpoint does not satisfy the policy or is
   *     inconsistent with {@code previous}: the log rewrote history, rolled back, or is showing
   *     different clients different views
   */
  public Checkpoint fetchConsistentCheckpoint(Checkpoint previous) throws IOException {
    if (!previous.origin().equals(policy.origin())) {
      throw new IllegalArgumentException("previous checkpoint is for a different log");
    }
    Checkpoint latest = fetchCheckpoint();
    Verification verification = tree(latest).verifyConsistency(previous);
    if (verification instanceof Verification.Invalid invalid) {
      throw new CheckpointRejectedException(
          "latest checkpoint (size "
              + latest.size()
              + ") is inconsistent with the previous one (size "
              + previous.size()
              + "): "
              + invalid.reason());
    }
    return latest;
  }

  /**
   * Opens the log's tree at a checkpoint, to verify entries and proofs.
   *
   * @param checkpoint a checkpoint accepted by this client's policy
   * @return the tree
   * @throws IllegalArgumentException if the checkpoint is for a different log
   */
  public TiledTree tree(Checkpoint checkpoint) {
    if (!checkpoint.origin().equals(policy.origin())) {
      throw new IllegalArgumentException("checkpoint is for a different log");
    }
    return TiledTree.of(checkpoint, reader);
  }
}
