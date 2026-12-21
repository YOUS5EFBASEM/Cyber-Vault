package vault.core;

import java.io.PrintWriter;

/**
 * Keeps replies that are too long for one line usable.
 *
 * <p>A reply that fits in one line is sent exactly as before, so every existing command keeps its
 * current shape. A longer reply is announced with {@code CHUNKED,<count>} and then sent as that
 * many lines, which the other side joins back together in order. The count and the total size are
 * both bounded, so a confused or hostile peer cannot make the reader reserve unlimited memory.
 *
 * <p>Only the transport changes: the payload itself (the {@code ALL_PERS,...} or {@code LOGS,...}
 * body) is byte for byte what it always was.
 */
public final class ReplyFraming {

    /** First word of the line that announces a long reply. */
    public static final String HEADER = "CHUNKED";

    /** Longest single line either side writes or accepts. */
    public static final int MAX_LINE_CHARS = 8192;

    /** Characters per line in a long reply, comfortably below {@link #MAX_LINE_CHARS}. */
    public static final int CHUNK_CHARS = 4000;

    /** Most lines one long reply may be split into. */
    public static final int MAX_CHUNKS = 1000;

    /** Largest reply this protocol will carry. */
    public static final int MAX_REPLY_CHARS = CHUNK_CHARS * MAX_CHUNKS;

    private ReplyFraming() {
    }

    /** True when the reply is short enough to travel as a single line. */
    public static boolean fitsOneLine(String reply) {
        return reply == null || reply.length() <= CHUNK_CHARS;
    }

    /** How many lines the reply needs. An empty reply needs none. */
    public static int chunkCount(String reply) {
        if (reply == null || reply.isEmpty()) {
            return 0;
        }
        return (reply.length() + CHUNK_CHARS - 1) / CHUNK_CHARS;
    }

    /** Returns the announced line count, or -1 when the line is not a framing header. */
    public static int parseHeader(String line) {
        if (line == null || !line.startsWith(HEADER + ",")) {
            return -1;
        }
        String tail = line.substring(HEADER.length() + 1).trim();
        if (tail.isEmpty() || tail.length() > 6) {
            return -1;
        }
        for (int i = 0; i < tail.length(); i++) {
            char c = tail.charAt(i);
            if (c < '0' || c > '9') {
                return -1;
            }
        }
        int count;
        try {
            count = Integer.parseInt(tail);
        } catch (NumberFormatException e) {
            return -1;
        }
        return (count >= 1 && count <= MAX_CHUNKS) ? count : -1;
    }

    /**
     * A {@link PrintWriter} that sends every reply as one line, or as a bounded set of lines when
     * the reply is long. Call sites keep writing {@code out.println(reply)}.
     */
    public static final class Writer extends PrintWriter {

        public Writer(java.io.Writer out, boolean autoFlush) {
            super(out, autoFlush);
        }

        /** Sends one complete reply, splitting it when it does not fit on one line. */
        public void send(String reply) {
            if (reply == null) {
                return;
            }
            int count = chunkCount(reply);
            if (count <= 1) {
                super.println(reply);
                return;
            }
            if (count > MAX_CHUNKS) {
                // Nothing this large is worth sending; say so instead of cutting the connection.
                super.println("FAILED,REPLY_TOO_LARGE");
                return;
            }
            super.println(HEADER + "," + count);
            for (int i = 0; i < count; i++) {
                int from = i * CHUNK_CHARS;
                int to = Math.min(reply.length(), from + CHUNK_CHARS);
                super.println(reply.substring(from, to));
            }
        }

        @Override
        public void println(String x) {
            send(x);
        }
    }
}
