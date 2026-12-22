# unrar5j

A pure Java RAR extractor (RAR 1.5 to RAR 7.x) with no native dependencies.

```
                        ___
 _  _ _ _  _ _ __ _ _ _| __| (_)
| || | ' \| '_/ _` | '_|__ \ | |
\__,_|_|_||_| \__,_|_| |___//__|

```

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://github.com/RealBurst/unrar5j/blob/main/LICENSE) [![Java](https://img.shields.io/badge/Java-8%2B-orange.svg)](https://www.oracle.com/java/) [![Maven Central](https://img.shields.io/badge/Maven%20Central-io.github.realburst-blue.svg)](https://central.sonatype.com/artifact/io.github.realburst/unrar5j)

## Features

- **Pure Java** - No native libraries or JNI required
- **Zero dependencies** - No external libraries required, native or otherwise
- **Lightweight** - ~14,000 lines of code covering full RAR4 and RAR5 support
- **RAR4 and RAR5** - Automatic format detection, no configuration needed
- **All compression versions** - RAR 1.5, RAR 2.x (including multimedia/audio mode), RAR 2.9-4.x and RAR 5.0-7.x
- **Encryption** - AES-128 (RAR4) and AES-256 (RAR5) decryption
- **Header Encryption** - Support for encrypted file names and headers
- **Compression** - LZ77-based decompression with Huffman coding, and the PPMd method of RAR 2.9-4.x
- **Filters** - DELTA, E8, E8E9 (x86), ITANIUM, RGB, AUDIO (RAR4) and ARM (RAR5) filter support
- **Large dictionaries** - RAR5 dictionaries above 1 GB and the RAR 7.0 algorithm (dictionaries above 4 GB)
- **Solid Archives** - Proper handling of solid compression
- **Multi-volume archives** - Extraction across split .partNN.rar sets
- **CRC32 Verification** - Integrity check on extracted files
- **BLAKE2sp Verification** - Stronger integrity check when present in RAR5 archives

## Requirements

- Java 8 or higher
- No external dependencies

## Installation

### Maven

```xml
<dependency>
  <groupId>io.github.realburst</groupId>
  <artifactId>unrar5j</artifactId>
  <version>{latest-release}</version>
</dependency>
```

### Gradle

```groovy
implementation 'io.github.realburst:unrar5j:{latest-release}'
```

## Command Line Usage

```
java -jar unrar5j.jar <archive.rar> [-o outputDir] [-p password] [-f filename]
```

The archive format (RAR4 or RAR5) is detected automatically.

### Options

| Option | Description |
| --- | --- |
| `-o <dir>` | Extract to specified directory (default: current directory) |
| `-p <password>` | Password for encrypted archives |
| `-f <filename>` | Extract only this specific file from the archive |

### Examples

```
# Extract to current directory
java -jar unrar5j.jar archive.rar

# Extract to a specific directory
java -jar unrar5j.jar archive.rar -o ./output

# Extract an encrypted archive
java -jar unrar5j.jar encrypted.rar -p mysecretpassword

# Extract a single file from an archive
java -jar unrar5j.jar archive.rar -f "path/to/document.pdf"

# Combine options
java -jar unrar5j.jar encrypted.rar -o ./output -p secret -f path/to/myfile.txt
```

## Library Usage

### Extract an archive

```java
import be.stef.rar.Unrar5j;
import be.stef.rar.ExtractionResult;

// Extract without password (RAR4 or RAR5 detected automatically)
ExtractionResult result = Unrar5j.extract("archive.rar", "./output", null);

// Extract with password
ExtractionResult result = Unrar5j.extract("encrypted.rar", "./output", "mypassword");

// Check results
System.out.println("Extracted: " + result.successCount + "/" + result.totalFiles);
if (result.errorCount > 0) {
    result.print();  // Print detailed error report
}

// Check overall success
if (result.isSuccess()) {
    System.out.println("All files extracted successfully.");
}
```

### Extract a single file

```java
import be.stef.rar.Unrar5j;
import be.stef.rar.ExtractionResult;

ExtractionResult result = Unrar5j.extract("archive.rar", "./output", null, "path/to/document.pdf");
result.print();
```

### Detect archive format

```java
import be.stef.rar.Unrar5j;

int format = Unrar5j.detectFormat("archive.rar");
if (format == Unrar5j.FORMAT_RAR5) {
    System.out.println("RAR5 archive");
} else if (format == Unrar5j.FORMAT_RAR4) {
    System.out.println("RAR4 archive");
} else {
    System.out.println("Unknown format");
}
```

### Check if password is required

```java
import be.stef.rar.Unrar5j;

if (Unrar5j.isEncrypted("archive.rar")) {
    System.out.println("Password required");
}
```

### List and stream entries from a seekable source

`RarArchive` accepts a caller-owned `SeekableByteChannel`. The channel can read
from a file or any other source that supports positioning and length. This API
reads the headers without loading the archive into memory, and writes the chosen
entry to a caller-owned stream.

```java
import be.stef.rar.RarArchive;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.Files;
import java.nio.file.Paths;

// In a method with the password and OutputStream supplied by the caller:
try (SeekableByteChannel channel = Files.newByteChannel(Paths.get("archive.rar"))) {
    RarArchive archive = RarArchive.open(channel, password); // null if no password
    for (RarArchive.Entry entry : archive.getEntries()) {
        if (!entry.isDirectory() && entry.getName().equals("docs/report.txt")) {
            archive.extract(entry, output);
            break;
        }
    }
}
```

This API supports single-volume archives. By default the RAR5 decoder window is
limited only by the Java heap. To cap the memory it may use (for example on
Android), call `setMaxDictionarySize` after `open`; an entry that would need a
larger window is refused with an `IOException` before any allocation:

```java
RarArchive archive = RarArchive.open(channel, password);
archive.setMaxDictionarySize(128L * 1024 * 1024); // bytes, 0 = no limit (default)
```

The limit applies to the memory really needed: the window of a non-solid entry
is at most twice its unpacked size, whatever its dictionary, while a solid
entry needs its whole dictionary. `Rar5Unpacker.requiredWindowSize(...)` returns
the value that is checked.

For encrypted headers, `areHeadersLocked()` reports when the archive needs to be
reopened with a password. Encrypted entries in a clear index can be listed
without a password. Extraction verifies the result as it streams, so discard
partial output if it throws. The archive does not close the channel or close
or flush the output stream. Extracting entries in archive order reuses solid
decoder state. Use separate channels and archive instances for concurrent
extraction.

## ExtractionResult fields

| Field | Type | Description |
| --- | --- | --- |
| `successCount` | `int` | Number of successfully extracted files |
| `errorCount` | `int` | Number of files that failed to extract |
| `totalFiles` | `int` | Total number of files in the archive |
| `unpackedFiles` | `ArrayList<String>` | List of successfully extracted file names |
| `failedFiles` | `ArrayList<String>` | List of failed file names |
| `passwordStatus` | `int` | 0=N/A, 1=password OK, 2=wrong password |
| `errors` | `List<ExtractionError>` | Detailed error list |

## Supported Features

| Feature | RAR4 (1.5 - 4.x) | RAR5 (5.0 - 7.x) |
| --- | --- | --- |
| Store (no compression) | Yes | Yes |
| Compressed extraction | Yes | Yes |
| Solid archives | Yes | Yes |
| Multi-volume sets | Yes | Yes |
| AES encryption (data) | Yes | Yes |
| Encrypted headers and names | Yes | Yes |
| Encrypted multi-volume | Yes | Yes |
| CRC32 verification | Yes | Yes |
| DELTA / E8 / E8E9 filters | Yes | Yes |
| RGB / AUDIO / ITANIUM filters | Yes | n/a |
| ARM filter | n/a | Yes |
| BLAKE2sp verification | n/a | Yes |
| PPMd method | Yes | n/a |
| RAR 1.5 / 2.x compression (incl. audio mode) | Yes | n/a |
| Dictionaries above 1 GB | n/a | Yes |
| RAR 7.0 algorithm (dictionaries above 4 GB) | n/a | Yes |
| Recovery records | No | No |

## What is not supported

- Creating or modifying archives. This is a reader only.
- RAR 1.3 / 1.4 archives (`RE~^` signature).
- The old RAR 1.5 / 2.x encryption (archives encrypted with RAR 2.x or earlier).
- RAR5 file references (archives created with `rar -oi`).
- Custom RAR 2.9-4.x VM programs other than the standard filters.
- Archive comments and recovery records are skipped rather than exposed.

## Memory

RAR 1.5 / 2.x / 2.9-4.x windows are fixed (64 KB, 1 MB and 4 MB). A RAR5 window
is at most twice the unpacked size of a non-solid file, and the full dictionary
for a solid archive. Dictionaries above 1 GB (RAR 5.0 `-md2g` / `-md4g`, RAR 7.0)
need a Java heap at least as large as the dictionary, for example `-Xmx6g` for
a 5 GB dictionary.

## Building

```
# Windows - builds dist\unrar5j-<version>.jar and the sources jar
build.bat {latest-release}

# Linux / macOS
find src -name "*.java" | xargs javac -d bin
mkdir -p bin/META-INF && cp LICENSE NOTICE bin/META-INF/
jar cfe unrar5j.jar be.stef.rar.Unrar5j -C bin .
```

The LICENSE and NOTICE files must be included in the jar (META-INF), as
required by the licenses of the third-party code listed in NOTICE.

## License

Apache License 2.0 - See [LICENSE](https://github.com/RealBurst/unrar5j/blob/main/LICENSE)

Some decompression code is ported from projects under compatible licenses
(BSD 2-clause, MIT, public domain). Their copyright notices are kept in the
source files and in [NOTICE](https://github.com/RealBurst/unrar5j/blob/main/NOTICE).

Versions up to 2.1.0 contained decompression code partially derived or inspired by 7-Zip and
junrar. Since 3.0.0 this code has been replaced by the ports listed below.

## Author

**Stephane BURY**

## Acknowledgments

- RAR5 decompression is a Java port of the RAR5 reader of [libarchive](https://github.com/libarchive/libarchive) by Grzegorz Antoniak (BSD 2-clause license).
- RAR 2.9-4.x decompression is a Java port of the RAR reader of libarchive by Tim Kientzle and Andres Mejia (BSD 2-clause license), extended with solid archive support.
- The PPMd var.H model is a Java port of Ppmd7 by Igor Pavlov, based on PPMd by Dmitry Shkarin (public domain).
- RAR 1.5 and 2.x decompression is a Java port of [KaitoKit](https://github.com/shunnag/kaitokit) by shunnag (MIT license).
- The ITANIUM filter and the RAR 7.0 algorithm follow the format descriptions published by [bitplane/rar-research](https://github.com/bitplane/rar-research) and KaitoKit.
- Thanks to [dev2ex](https://github.com/dev2ex) for the seekable `RarArchive` API and some fixes.