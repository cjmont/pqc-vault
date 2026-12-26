package io.github.cjmont.pqcvault;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Every Java example of the documentation that uses pqc-vault runs.
 *
 * <p>Each {@code java} block of this package's README, of the repository's
 * README and of the site sources ({@code site/<lang>/*.md}) that imports the
 * library is a complete program: it is run on its own, in a new JVM, with the
 * library on the class path, and must exit without an error. (The examples
 * that use only the JDK are run by {@code scripts/build-docs.mjs}.)
 *
 * <p>The examples that need a framework (Spring, JPA) cannot run on their own.
 * Each of them is a file of the sample project in {@code examples/spring-boot},
 * which has its own tests, and must say the same as that file.
 */
class DocsTest {
    private static final Pattern BLOCK = Pattern.compile("(?ms)^```java\\n(.*?)^```");

    private static Path repository() {
        return Paths.get(System.getProperty("pqcvault.repository", "../..")).toAbsolutePath().normalize();
    }

    static Stream<Arguments> examples() throws IOException {
        Path repository = repository();
        List<Path> sources = new ArrayList<>();
        sources.add(repository.resolve("packages/pqc-vault-java/README.md"));
        sources.add(repository.resolve("README.md"));
        Path site = repository.resolve("site");
        if (Files.isDirectory(site)) {
            try (DirectoryStream<Path> languages = Files.newDirectoryStream(site, Files::isDirectory)) {
                for (Path language : languages) {
                    try (DirectoryStream<Path> pages = Files.newDirectoryStream(language, "*.md")) {
                        for (Path page : pages) {
                            sources.add(page);
                        }
                    }
                }
            }
        }

        List<Arguments> found = new ArrayList<>();
        for (Path source : sources) {
            if (!Files.isRegularFile(source)) {
                continue;
            }
            String text = new String(Files.readAllBytes(source), UTF_8).replace("\r\n", "\n");
            Matcher block = BLOCK.matcher(text);
            for (int number = 1; block.find(); number++) {
                if (block.group(1).contains("io.github.cjmont.pqcvault") && !needsFramework(block.group(1))) {
                    String name = repository.relativize(source).toString().replace('\\', '/') + "#" + number;
                    found.add(Arguments.of(name, block.group(1)));
                }
            }
        }
        return found.stream();
    }

    private static boolean needsFramework(String code) {
        return code.contains("org.springframework") || code.contains("jakarta.persistence");
    }

    static Stream<Arguments> frameworkExamples() throws IOException {
        Path repository = repository();
        List<Arguments> found = new ArrayList<>();
        Path site = repository.resolve("site");
        if (!Files.isDirectory(site)) {
            return found.stream();
        }
        try (Stream<Path> pages = Files.walk(site, 2)) {
            for (Path page : (Iterable<Path>) pages.filter(path -> path.toString().endsWith(".md")).sorted()::iterator) {
                String text = new String(Files.readAllBytes(page), UTF_8).replace("\r\n", "\n");
                Matcher block = BLOCK.matcher(text);
                for (int number = 1; block.find(); number++) {
                    if (needsFramework(block.group(1))) {
                        String name = repository.relativize(page).toString().replace('\\', '/') + "#" + number;
                        found.add(Arguments.of(name, block.group(1)));
                    }
                }
            }
        }
        return found.stream();
    }

    /** The code without comments and blank lines, so a translated comment does not count as a difference. */
    private static String statements(String code) {
        StringBuilder kept = new StringBuilder();
        for (String line : code.replace("\r\n", "\n").split("\n")) {
            String statement = line.replaceFirst("\\s*//.*$", "");
            if (!statement.trim().isEmpty()) {
                kept.append(statement).append('\n');
            }
        }
        return kept.toString();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("frameworkExamples")
    void frameworkExampleIsAFileOfTheSampleProject(String name, String code) throws IOException {
        Matcher type = Pattern.compile("(?m)^(?:public )?(?:class|interface|record) (\\w+)").matcher(code);
        assertTrue(type.find(), name + " declares a type");
        String file = type.group(1) + ".java";

        Path sources = repository().resolve("examples/spring-boot/src");
        List<Path> matches = new ArrayList<>();
        try (Stream<Path> files = Files.walk(sources)) {
            files.filter(path -> path.getFileName().toString().equals(file)).forEach(matches::add);
        }
        assertEquals(1, matches.size(), name + ": " + file + " in examples/spring-boot");
        String sample = new String(Files.readAllBytes(matches.get(0)), UTF_8);
        assertEquals(statements(sample), statements(code), name + " and " + file + " say the same");
    }

    private static int javaVersion() {
        String specification = System.getProperty("java.specification.version", "8");
        return Integer.parseInt(specification.startsWith("1.") ? specification.substring(2) : specification);
    }

    @Test
    void thereAreExamples() throws IOException {
        assumeTrue(Files.isRegularFile(repository().resolve("packages/pqc-vault-java/README.md")),
                "not running from the repository");
        assertFalse(examples().count() < 5, "the README of the package has Java examples");
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("examples")
    void exampleRuns(String name, String code, @TempDir Path directory) throws Exception {
        // Running a source file directly needs Java 11.
        assumeTrue(javaVersion() >= 11, "the examples are run with the source launcher of Java 11 and newer");

        Path program = directory.resolve("Example.java");
        Files.write(program, code.getBytes(UTF_8));
        Path output = directory.resolve("output.txt");

        List<String> command = new ArrayList<>();
        command.add(Paths.get(System.getProperty("java.home"), "bin", "java").toString());
        if (javaVersion() >= 24) {
            command.add("--enable-native-access=ALL-UNNAMED");
        }
        String library = System.getProperty("pqcvault.library.path", "");
        if (!library.isEmpty()) {
            command.add("-Dpqcvault.library.path=" + new File(library).getAbsolutePath());
        }
        command.add("-cp");
        command.add(System.getProperty("java.class.path"));
        command.add(program.toString());

        Process process = new ProcessBuilder(command)
                .directory(directory.toFile())
                .redirectErrorStream(true)
                .redirectOutput(output.toFile())
                .start();
        if (!process.waitFor(180, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new AssertionError(name + " did not finish");
        }
        assertEquals(0, process.exitValue(), () -> {
            try {
                return name + "\n" + new String(Files.readAllBytes(output), UTF_8);
            } catch (IOException error) {
                return name;
            }
        });
    }
}
