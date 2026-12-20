/*
 * Copyright 2026 dev2ex
 *
 * Licensed under the Apache License, Version 2.0.
 * You may obtain a copy of the License at https://www.apache.org/licenses/LICENSE-2.0
 */
package be.stef.rar;

import be.stef.rar.util.Blake2sp;
import be.stef.rar.util.Blake2spOutputStream;
import be.stef.rar.util.CrcOutputStream;
import be.stef.rar.util.NullOutputStream;
import be.stef.rar4.Rar4HeaderParser;
import be.stef.rar4.blocks.Rar4FileBlock;
import be.stef.rar4.crypto.Rar4Crypto;
import be.stef.rar4.crypto.Rar4DecryptInputStream;
import be.stef.rar4.decompress.Rar4Decompressor;
import be.stef.rar4.decompress.Rar4DecompressorRegistry;
import be.stef.rar5.Rar5Reader;
import be.stef.rar5.blocks.Rar5FileBlock;
import be.stef.rar5.crypto.Rar5Crypto;
import be.stef.rar5.decompress.Rar5Unpacker;
import be.stef.rar5.extra.Rar5ExtraCrypto;
import be.stef.rar5.extra.Rar5ExtraHash;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Collections;
import java.util.GregorianCalendar;
import java.util.List;
import java.util.Objects;
import java.util.zip.CRC32;

/**
 * Reads a single-volume RAR4 or RAR5 archive without opening a local file.
 * The caller owns the channel and must keep it open and unchanged while using
 * this archive. Use a separate channel and archive for concurrent reads.
 */
public final class RarArchive {
    private static final long MAX_DICTIONARY = 1L << 40;
    private static final int MAX_KDF_EXPONENT = 24;

    private final SeekableByteChannel channel;
    private final String password;
    private final boolean headersLocked;
    private final List<Entry> entries;
    private final Map<String, DerivedKeys> derivedKeys = new HashMap<>();
    private Rar4DecompressorRegistry registry;
    private Rar5Unpacker decoder;
    private int lastDecoded = -1;
    private long maxWindowSize;

    private RarArchive(SeekableByteChannel channel, String password, boolean headersLocked,
                       List<Entry> entries) {
        this.channel = channel;
        this.password = password;
        this.headersLocked = headersLocked;
        this.entries = Collections.unmodifiableList(entries);
        Entry previousFile = null;
        int chainStart = 0;
        boolean chainEncrypted = false;
        for (int index = 0; index < entries.size(); index++) {
            Entry entry = entries.get(index);
            entry.index = index;
            if (!entry.isDirectory() && !entry.isEmptyRar5()) {
                if (!entry.isSolid()) {
                    chainStart = index;
                    chainEncrypted = false;
                } else if (previousFile != null) {
                    previousFile.hasSolidSuccessor = true;
                }
                previousFile = entry;
                chainEncrypted |= entry.isEncrypted();
            }
            entry.chainStart = chainStart;
            entry.chainEncrypted = chainEncrypted;
        }
    }

    /**
     * Reads the archive index. A null password leaves encrypted headers locked.
     * For archives with clear headers, entry metadata is available regardless of
     * whether file data is encrypted.
     */
    public static RarArchive open(SeekableByteChannel channel, String password) throws IOException {
        channel.position(0);
        ByteBuffer signature = ByteBuffer.allocate(8);
        while (signature.hasRemaining() && channel.read(signature) > 0) {
            // Gather the signature even if the channel returns short reads.
        }
        List<Entry> entries = new ArrayList<>();
        if (Rar5Reader.verifySignature(signature.array())) {
            Rar5Reader reader = new Rar5Reader(password);
            if (!reader.read(channel)) throw new IOException("Invalid RAR5 archive");
            if (reader.hasEncryptedHeaders() && password == null) {
                return new RarArchive(channel, null, true, entries);
            }
            if (reader.getMainArchive() == null) throw new IOException("Missing RAR5 main header");
            if (reader.getMainArchive().isVolume()) throw new IOException("Multi-volume RAR archive");
            for (Rar5FileBlock file : reader.getFileBlocks()) entries.add(new Entry(null, file));
        } else {
            Rar4HeaderParser reader = new Rar4HeaderParser();
            boolean parsed = reader.parse(channel, password);
            if (reader.hasEncryptedHeaders() && password == null) {
                return new RarArchive(channel, null, true, entries);
            }
            if (!parsed || reader.getMainBlock() == null) throw new IOException("Invalid RAR4 archive");
            if (reader.isVolume()) throw new IOException("Multi-volume RAR archive");
            for (Rar4FileBlock file : reader.getFileBlocks()) entries.add(new Entry(file, null));
        }
        return new RarArchive(channel, password, false, entries);
    }

    /**
     * Limits the memory used by the RAR5 decoder window, in bytes. An entry
     * that would need a larger window is refused with an IOException before
     * any allocation. 0 (the default) means no limit other than the Java heap.
     *
     * <p>The window of a non-solid entry is at most twice its unpacked size,
     * whatever its dictionary; a solid entry needs its whole dictionary (see
     * {@link Rar5Unpacker#requiredWindowSize(long, long, boolean)}). Version
     * 2.1.0 refused every RAR5 dictionary above 128 MB; to keep a similar
     * limit, call {@code setMaxDictionarySize(128L * 1024 * 1024)}.</p>
     *
     * @param bytes maximum window size in bytes, or 0 for no limit
     */
    public void setMaxDictionarySize(long bytes) {
        if (bytes < 0) throw new IllegalArgumentException("Negative dictionary size limit: " + bytes);
        maxWindowSize = bytes;
    }

    /** @return the limit set with {@link #setMaxDictionarySize(long)}, 0 if none */
    public long getMaxDictionarySize() {
        return maxWindowSize;
    }

    public boolean areHeadersLocked() {
        return headersLocked;
    }

    /** Entries in physical archive order. Empty while the headers are locked. */
    public List<Entry> getEntries() {
        return entries;
    }

    /** True if opening this entry requires a password, including its solid predecessors. */
    public boolean requiresPassword(Entry entry) {
        indexOf(entry);
        return entry.isEmptyRar5() ? entry.isEncrypted() : entry.chainEncrypted;
    }

    /**
     * Streams one file to the caller's output without closing or flushing it.
     * Solid predecessors are decoded internally. An IOException can occur after
     * bytes have been written, including when final integrity checks fail.
     */
    public void extract(Entry entry, OutputStream output) throws IOException {
        if (headersLocked || entry.isDirectory()) throw new IOException("RAR file entry required");
        int target = indexOf(entry);
        Objects.requireNonNull(output, "output");
        if (password == null && requiresPassword(entry)) throw new IOException("RAR password required");
        if (entry.isEmptyRar5()) {
            // Verify the empty payload independently of the solid dictionary.
            try {
                decodeRar5(entry.rar5, null, output);
            } catch (IOException e) {
                throw e;
            } catch (Exception e) {
                throw new IOException("Cannot verify empty RAR5 entry", e);
            }
            return;
        }
        int start = entry.chainStart;
        if (lastDecoded >= start && lastDecoded < target) {
            start = lastDecoded + 1;
        } else {
            resetDecoder();
        }
        OutputStream discard = new NullOutputStream();
        boolean complete = false;
        try {
            for (int index = start; index <= target; index++) {
                Entry current = entries.get(index);
                if (current.isDirectory() || current.isEmptyRar5()) continue;
                OutputStream sink = index == target ? output : discard;
                if (current.rar4 != null) {
                    if (registry == null) registry = new Rar4DecompressorRegistry();
                    decodeRar4(current.rar4, registry, sink);
                } else {
                    if (decoder == null) decoder = new Rar5Unpacker();
                    decodeRar5(current.rar5, decoder, sink);
                }
            }
            lastDecoded = target;
            complete = true;
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            String detail = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            throw new IOException("Cannot decode RAR entry: " + detail, e);
        } finally {
            if (!complete || !entry.hasSolidSuccessor) resetDecoder();
        }
    }

    private void resetDecoder() {
        if (decoder != null) decoder.releaseResources();
        decoder = null;
        registry = null;
        lastDecoded = -1;
    }

    private int indexOf(Entry entry) {
        Objects.requireNonNull(entry, "entry");
        int index = entry.index;
        if (index >= entries.size() || entries.get(index) != entry) {
            throw new IllegalArgumentException("Entry belongs to a different archive");
        }
        return index;
    }

    private void decodeRar4(Rar4FileBlock file, Rar4DecompressorRegistry registry,
                            OutputStream output) throws Exception {
        InputStream packed = packedInput(file.getDataStart(), file.getPackedSize());
        InputStream source = file.isEncrypted()
            ? new Rar4DecryptInputStream(packed, Rar4Crypto.buildDecipher(password, file.getSalt()))
            : packed;
        CRC32 crc = new CRC32();
        SizedOutput checked = new SizedOutput(new CrcOutputStream(output, crc), file.getUnpackedSize());
        try (InputStream input = source) {
            Rar4Decompressor decoder = registry.resolve(file.getCompressionMethod(), file.getRequiredVersion());
            decoder.resetState(file.isSolid());
            decoder.decompress(input, checked, file);
        }
        checked.verifySize("RAR4");
        if (crc.getValue() != file.getCrc32()) throw new IOException("RAR4 entry checksum mismatch");
    }

    private void decodeRar5(Rar5FileBlock file, Rar5Unpacker decoder,
                            OutputStream output) throws Exception {
        long packedSize = file.getDataEnd() - file.getDataStart();
        boolean empty = packedSize == 0 && file.getUnpackedSize() == 0;
        InputStream packed = packedInput(file.getDataStart(), packedSize);
        Rar5ExtraCrypto crypto = file.getCrypto();
        InputStream source = packed;
        byte[] hashKey = null;
        if (crypto != null) {
            if (crypto.getAlgorithm() != 0 || crypto.getKdfIterationExponent() > MAX_KDF_EXPONENT) {
                throw new IOException("Unsupported RAR5 encryption settings");
            }
            String key = crypto.getKdfIterationExponent() + ":" + Base64.getEncoder().encodeToString(crypto.getSalt());
            DerivedKeys keys = derivedKeys.computeIfAbsent(key, ignored -> new DerivedKeys());
            if (crypto.hasPasswordCheck()) {
                if (keys.checkHash == null) keys.checkHash = Rar5Crypto.derivePasswordCheckHash(password, crypto);
                if (!Rar5Crypto.verifyPassword(crypto, keys.checkHash)) throw new IOException("Incorrect RAR password");
            }
            if (keys.encryptionKey == null) {
                keys.encryptionKey = Rar5Crypto.deriveKey(password, crypto.getSalt(), crypto.getKdfIterationExponent());
            }
            source = Rar5Crypto.createDecryptingStream(packed, keys.encryptionKey, crypto.getInitVector());
            if (source == null) throw new IOException("Cannot initialize RAR5 decryption");
            if (crypto.useMAC()) {
                if (keys.hashKey == null) keys.hashKey = Rar5Crypto.deriveCrcHashKeyN16_Standard(password, crypto);
                hashKey = keys.hashKey;
            }
        }
        CRC32 crc = new CRC32();
        Rar5ExtraHash hash = file.getHash();
        Blake2sp.Digest digest = hash != null && hash.isBlake2sp() ? new Blake2sp.Digest() : null;
        OutputStream verified = file.hasCRC() ? new CrcOutputStream(output, crc) : output;
        if (digest != null) verified = new Blake2spOutputStream(verified, digest);
        SizedOutput checked = new SizedOutput(verified, file.getUnpackedSize());
        try (InputStream input = source) {
            int method = file.getCompressionMethod();
            if (empty || method == 0) {
                copyStored(input, checked, file.getUnpackedSize());
            } else {
                long dictionary = file.getWindowSize();
                if (method < 1 || method > 5 || dictionary < 1 || dictionary > MAX_DICTIONARY) {
                    throw new IOException("Unsupported RAR5 compression settings");
                }
                if (maxWindowSize > 0) {
                    long needed = Rar5Unpacker.requiredWindowSize(dictionary, file.getUnpackedSize(), file.isSolid());
                    if (needed > maxWindowSize) throw new IOException("RAR5 entry needs a " + (needed >> 20) + " MB window, above the limit of " + (maxWindowSize >> 20) + " MB set with setMaxDictionarySize()");
                }
                decoder.unpack(input, checked, file.getUnpackedSize(), dictionary, file.isSolid(), file.isV7());
            }
        }
        checked.verifySize("RAR5");
        if (file.hasCRC()) {
            boolean matches = hashKey != null
                ? Rar5Crypto.verifyCrcWithHMAC(crc.getValue(), file.getCRC(), hashKey)
                : crc.getValue() == file.getCRC();
            if (!matches) throw new IOException("RAR5 entry checksum mismatch");
        }
        if (digest != null && !Rar5Crypto.verifyBlake2sp(digest.digest(), hash.getHash(), hashKey)) {
            throw new IOException("RAR5 entry BLAKE2sp mismatch");
        }
    }

    private static final class DerivedKeys {
        byte[] checkHash;
        byte[] encryptionKey;
        byte[] hashKey;
    }

    private static void copyStored(InputStream input, OutputStream output, long remaining) throws IOException {
        byte[] buffer = new byte[8192];
        while (remaining > 0) {
            int count = input.read(buffer, 0, (int) Math.min(remaining, buffer.length));
            if (count < 0) throw new EOFException("Truncated stored RAR entry");
            output.write(buffer, 0, count);
            remaining -= count;
        }
    }

    private InputStream packedInput(long start, long size) throws IOException {
        if (start < 0 || size < 0 || start > channel.size() - size) {
            throw new EOFException("Invalid RAR entry extent");
        }
        channel.position(start);
        return new InputStream() {
            private long remaining = size;
            private final byte[] single = new byte[1];

            @Override
            public int read() throws IOException {
                return read(single, 0, 1) < 0 ? -1 : single[0] & 0xff;
            }

            @Override
            public int read(byte[] bytes, int offset, int length) throws IOException {
                if (length == 0) return 0;
                if (remaining == 0) return -1;
                int count = channel.read(ByteBuffer.wrap(bytes, offset, (int) Math.min(remaining, length)));
                if (count <= 0) throw new EOFException("Truncated RAR entry");
                remaining -= count;
                return count;
            }
        };
    }

    private static final class SizedOutput extends OutputStream {
        private final OutputStream output;
        private final long expected;
        private long remaining;

        SizedOutput(OutputStream output, long size) throws IOException {
            if (size < 0) throw new IOException("Unknown RAR entry size");
            this.output = output;
            this.expected = size;
            this.remaining = size;
        }

        @Override
        public void write(int value) throws IOException {
            consume(1);
            output.write(value);
        }

        @Override
        public void write(byte[] bytes, int offset, int length) throws IOException {
            consume(length);
            output.write(bytes, offset, length);
        }

        private void consume(int count) throws IOException {
            if (count > remaining) throw new IOException("RAR entry exceeds its declared size");
            remaining -= count;
        }

        void verifySize(String format) throws IOException {
            if (remaining != 0) {
                throw new EOFException("Truncated " + format + " entry output: expected "
                    + expected + " bytes, decoded " + (expected - remaining));
            }
        }
    }

    /** An archive entry handle, valid only with the archive that returned it. */
    public static final class Entry {
        private final Rar4FileBlock rar4;
        private final Rar5FileBlock rar5;
        private int index;
        private int chainStart;
        private boolean chainEncrypted;
        private boolean hasSolidSuccessor;

        private Entry(Rar4FileBlock rar4, Rar5FileBlock rar5) {
            this.rar4 = rar4;
            this.rar5 = rar5;
        }

        public String getName() { return rar4 != null ? rar4.getFileName().replace('\\', '/') : rar5.getFileName(); }
        private boolean isEmptyRar5() {
            return rar5 != null && rar5.getDataStart() == rar5.getDataEnd() && rar5.getUnpackedSize() == 0;
        }

        public boolean isDirectory() { return rar4 != null ? rar4.isDirectory() : rar5.isDirectory(); }
        public boolean isEncrypted() { return rar4 != null ? rar4.isEncrypted() : rar5.isEncrypted(); }
        public boolean isSolid() { return rar4 != null ? rar4.isSolid() : rar5.isSolid(); }

        public long getUnpackedSize() {
            if (isDirectory()) return 0;
            return rar4 != null ? rar4.getUnpackedSize() : rar5.getUnpackedSize();
        }

        public long getModifiedTimeMillis() {
            if (rar5 != null) return rar5.getUnixMTime() * 1000;
            int time = (int) rar4.getFileTime();
            if (time == 0) return 0;
            return new GregorianCalendar(1980 + (time >>> 25), ((time >>> 21) & 15) - 1,
                (time >>> 16) & 31, (time >>> 11) & 31, (time >>> 5) & 63,
                (time & 31) * 2).getTimeInMillis();
        }
    }
}
