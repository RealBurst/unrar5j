import be.stef.rar.RarArchive;
import be.stef.rar5.Rar5Reader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.zip.CRC32;

// javac -d out $(find src -name '*.java') tests/SeekableRegression.java && java -cp out SeekableRegression
public final class SeekableRegression {
    public static void main(String[] args) throws Exception {
        Path file = Files.createTempFile("seekable", ".rar");
        try {
            // RAR5, one empty file, no timestamps.
            byte[] empty = Base64.getDecoder().decode(
                "UmFyIRoHAQAzkrXlCgEFBgAFAQGAgAAzOqlEFwICgAAEgACkgwIAAAAAgAABBWVtcHR5HXdWUQMFBAA=");
            Files.write(file, empty);
            extractEmpty(file, false);
            empty[38] = 1; // Change the file CRC and repair the enclosing header CRC.
            CRC32 crc = new CRC32();
            crc.update(empty, 27, 24);
            ByteBuffer.wrap(empty).order(ByteOrder.LITTLE_ENDIAN).putInt(23, (int) crc.getValue());
            Files.write(file, empty);
            extractEmpty(file, true);

            // RAR5 -hpsecret containing "a". Remove the final byte of the encrypted end header.
            byte[] locked = Base64.getDecoder().decode(
                "UmFyIRoHAQCXC8+7IQQAAAEPYoAABNpAffxFOkiX1OyiSgt5brAIprTF+bfpHlItdBOVidALLlxb" +
                "xS2ZWkD9okYbjJAfnCR+AzsokqZc24iO5gYV0Qxx1ws60r/gI5dM6yc3i+ZpPBWf1HGwYxqywMss" +
                "vIv8YE9vmBeRc1P0Yz3Cst/42pSVjSVendHAt/Cd8l5lRjMs/eXRthL7u0BTNRdJVvRfsnSVRjSp" +
                "a4wHjS9lRtcSGfEB2CcvhsM268m1KA6p4wNI4+GbO2Jvu3scSPIKv1zJKK5TcGjDU+V/");
            Files.write(file, java.util.Arrays.copyOf(locked, locked.length - 1));
            Rar5Reader reader = new Rar5Reader("secret");
            if (!reader.read(file.toFile()) || reader.getFileBlocks().size() != 1)
                throw new AssertionError("Legacy recovery failed");
            if (new Rar5Reader("wrong").read(file.toFile()))
                throw new AssertionError("Wrong password accepted");
            try (SeekableByteChannel channel = Files.newByteChannel(file)) {
                try {
                    RarArchive.open(channel, "secret");
                    throw new AssertionError("Truncated header accepted");
                } catch (IOException expected) {
                    if (!expected.getMessage().contains("Truncated")) throw expected;
                }
            }
        } finally {
            Files.deleteIfExists(file);
        }
    }

    private static void extractEmpty(Path file, boolean corrupt) throws IOException {
        try (SeekableByteChannel channel = Files.newByteChannel(file)) {
            RarArchive archive = RarArchive.open(channel, null);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            try {
                archive.extract(archive.getEntries().get(0), out);
                if (corrupt || out.size() != 0) throw new AssertionError("Invalid empty entry");
            } catch (IOException e) {
                if (!corrupt || !e.getMessage().contains("checksum")) throw e;
            }
        }
    }
}
