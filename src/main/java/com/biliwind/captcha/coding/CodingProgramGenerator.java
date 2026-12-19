package com.biliwind.captcha.coding;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Random;

/**
 * 高速多语言 Hello World 拼写错误代码生成器（纯内存微秒级生成，零外部依赖）。
 *
 * <p>内置 12 种主流编程语言的典型 Hello World 模板，并在随机选定的某一行关键字、标识符或
 * 问候语单词中动态注入清晰且无歧义的拼写错误（相邻字母换位、漏字、重字或安全键位替换），
 * 其余所有代码行均保持完全正确与地道。</p>
 */
public final class CodingProgramGenerator {

    private static final Map<CodingLanguage, List<CodeTemplate>> TEMPLATES = buildTemplates();

    /**
     * 安全 QWERTY 邻近键替换表（避开 l/I/1、O/0 等易混淆字符，确保人眼清晰可辨）。
     */
    private static final Map<Character, char[]> SAFE_NEIGHBORS = Map.ofEntries(
            Map.entry('a', new char[]{'s', 'q', 'z'}),
            Map.entry('b', new char[]{'v', 'n', 'g'}),
            Map.entry('c', new char[]{'x', 'v', 'd'}),
            Map.entry('d', new char[]{'s', 'f', 'e'}),
            Map.entry('e', new char[]{'w', 'r', 'd'}),
            Map.entry('f', new char[]{'d', 'g', 'r'}),
            Map.entry('g', new char[]{'f', 'h', 't'}),
            Map.entry('h', new char[]{'g', 'j', 'y'}),
            Map.entry('i', new char[]{'u', 'o', 'k'}),
            Map.entry('k', new char[]{'j', 'm', 'i'}),
            Map.entry('m', new char[]{'n', 'k', 'j'}),
            Map.entry('n', new char[]{'b', 'm', 'h'}),
            Map.entry('o', new char[]{'i', 'p', 'k'}),
            Map.entry('p', new char[]{'o', 'k'}),
            Map.entry('r', new char[]{'e', 't', 'f'}),
            Map.entry('s', new char[]{'a', 'd', 'w'}),
            Map.entry('t', new char[]{'r', 'y', 'g'}),
            Map.entry('u', new char[]{'y', 'i', 'h'}),
            Map.entry('v', new char[]{'c', 'b', 'f'}),
            Map.entry('w', new char[]{'q', 'e', 's'}),
            Map.entry('y', new char[]{'t', 'u', 'h'})
    );

    private final Random random;

    public CodingProgramGenerator() {
        this(new SecureRandom());
    }

    public CodingProgramGenerator(Random random) {
        this.random = Objects.requireNonNull(random, "random must not be null");
    }

    /**
     * 从允许的语言列表中随机选取一种语言并生成带拼写错误的 Hello World 程序。
     */
    public GeneratedCodeChallenge generate(List<CodingLanguage> allowedLanguages) {
        List<CodingLanguage> pool = (allowedLanguages == null || allowedLanguages.isEmpty())
                ? List.of(CodingLanguage.values())
                : allowedLanguages;
        CodingLanguage language = pool.get(random.nextInt(pool.size()));
        return generate(language);
    }

    /**
     * 为指定编程语言快速生成一个带有单行拼写错误的 Hello World 程序。
     */
    public GeneratedCodeChallenge generate(CodingLanguage language) {
        Objects.requireNonNull(language, "language must not be null");
        List<CodeTemplate> candidates = TEMPLATES.get(language);
        CodeTemplate template = candidates.get(random.nextInt(candidates.size()));
        TypoTarget target = template.targets().get(random.nextInt(template.targets().size()));

        String originalLine = template.lines().get(target.lineIndex());
        String typoWord = introduceTypo(target.word());
        String mutatedLine = replaceTargetWord(originalLine, target.word(), typoWord);

        List<String> resultLines = new ArrayList<>(template.lines());
        resultLines.set(target.lineIndex(), mutatedLine);
        String code = String.join("\n", resultLines);

        return new GeneratedCodeChallenge(
                language,
                code,
                resultLines,
                target.lineIndex() + 1,
                mutatedLine,
                target.word(),
                typoWord);
    }

    /**
     * 对目标单词注入清晰可辨的拼写错误，保证结果一定与原单词不同。
     */
    String introduceTypo(String word) {
        int len = word.length();
        // 优先尝试随机策略：0=相邻字母换位, 1=漏字(len>=5), 2=重字, 3=邻近键替换
        int startStrategy = random.nextInt(4);
        for (int attempt = 0; attempt < 4; attempt++) {
            int strategy = (startStrategy + attempt) % 4;
            String candidate = switch (strategy) {
                case 0 -> trySwapAdjacent(word);
                case 1 -> len >= 5 ? tryOmitInteriorChar(word) : null;
                case 2 -> tryDuplicateInteriorChar(word);
                case 3 -> tryKeyboardSubstitution(word);
                default -> null;
            };
            if (candidate != null && !candidate.equals(word)) {
                return candidate;
            }
        }
        // 兜底：末尾追加一个明显重复字符
        return word + word.charAt(len - 1);
    }

    private String trySwapAdjacent(String word) {
        List<Integer> positions = new ArrayList<>();
        for (int i = 0; i < word.length() - 1; i++) {
            char a = word.charAt(i);
            char b = word.charAt(i + 1);
            if (Character.isLetter(a) && Character.isLetter(b)
                    && Character.toLowerCase(a) != Character.toLowerCase(b)
                    && Character.isLowerCase(a) == Character.isLowerCase(b)) {
                positions.add(i);
            }
        }
        if (positions.isEmpty()) {
            return null;
        }
        int pos = positions.get(random.nextInt(positions.size()));
        char[] chars = word.toCharArray();
        char tmp = chars[pos];
        chars[pos] = chars[pos + 1];
        chars[pos + 1] = tmp;
        return new String(chars);
    }

    private String tryOmitInteriorChar(String word) {
        if (word.length() < 5) {
            return null;
        }
        int pos = 1 + random.nextInt(word.length() - 2);
        return word.substring(0, pos) + word.substring(pos + 1);
    }

    private String tryDuplicateInteriorChar(String word) {
        List<Integer> positions = new ArrayList<>();
        for (int i = 1; i < word.length() - 1; i++) {
            char ch = word.charAt(i);
            if (Character.isLetter(ch) && ch != word.charAt(i - 1) && ch != word.charAt(i + 1) && ch != 'l' && ch != 'I') {
                positions.add(i);
            }
        }
        if (positions.isEmpty()) {
            return null;
        }
        int pos = positions.get(random.nextInt(positions.size()));
        return word.substring(0, pos + 1) + word.charAt(pos) + word.substring(pos + 1);
    }

    private String tryKeyboardSubstitution(String word) {
        List<Integer> positions = new ArrayList<>();
        for (int i = 1; i < word.length(); i++) {
            char ch = word.charAt(i);
            if (Character.isLowerCase(ch) && SAFE_NEIGHBORS.containsKey(ch)) {
                positions.add(i);
            }
        }
        if (positions.isEmpty()) {
            return null;
        }
        int pos = positions.get(random.nextInt(positions.size()));
        char original = word.charAt(pos);
        char[] neighbors = SAFE_NEIGHBORS.get(original);
        char replacement = neighbors[random.nextInt(neighbors.length)];
        char[] chars = word.toCharArray();
        chars[pos] = replacement;
        return new String(chars);
    }

    private static String replaceTargetWord(String line, String targetWord, String typoWord) {
        int idx = line.indexOf(targetWord);
        if (idx < 0) {
            throw new IllegalStateException("Target word '" + targetWord + "' not found in line: " + line);
        }
        return line.substring(0, idx) + typoWord + line.substring(idx + targetWord.length());
    }

    private static Map<CodingLanguage, List<CodeTemplate>> buildTemplates() {
        Map<CodingLanguage, List<CodeTemplate>> map = new EnumMap<>(CodingLanguage.class);

        map.put(CodingLanguage.JAVA, List.of(
                new CodeTemplate(
                        List.of(
                                "public class HelloWorld {",
                                "    public static void main(String[] args) {",
                                "        System.out.println(\"Hello, World!\");",
                                "    }",
                                "}"
                        ),
                        List.of(
                                new TypoTarget(0, "public"),
                                new TypoTarget(0, "class"),
                                new TypoTarget(1, "static"),
                                new TypoTarget(1, "String"),
                                new TypoTarget(2, "System"),
                                new TypoTarget(2, "println"),
                                new TypoTarget(2, "Hello"),
                                new TypoTarget(2, "World")
                        )
                )
        ));

        map.put(CodingLanguage.PYTHON, List.of(
                new CodeTemplate(
                        List.of(
                                "def main():",
                                "    message = \"Hello, World!\"",
                                "    print(message)",
                                "",
                                "if __name__ == \"__main__\":",
                                "    main()"
                        ),
                        List.of(
                                new TypoTarget(1, "message"),
                                new TypoTarget(1, "Hello"),
                                new TypoTarget(1, "World"),
                                new TypoTarget(2, "print"),
                                new TypoTarget(2, "message"),
                                new TypoTarget(4, "__name__"),
                                new TypoTarget(4, "__main__")
                        )
                )
        ));

        map.put(CodingLanguage.C, List.of(
                new CodeTemplate(
                        List.of(
                                "#include <stdio.h>",
                                "",
                                "int main(void) {",
                                "    printf(\"Hello, World!\\n\");",
                                "    return 0;",
                                "}"
                        ),
                        List.of(
                                new TypoTarget(0, "include"),
                                new TypoTarget(0, "stdio"),
                                new TypoTarget(2, "void"),
                                new TypoTarget(3, "printf"),
                                new TypoTarget(3, "Hello"),
                                new TypoTarget(3, "World"),
                                new TypoTarget(4, "return")
                        )
                )
        ));

        map.put(CodingLanguage.CPP, List.of(
                new CodeTemplate(
                        List.of(
                                "#include <iostream>",
                                "",
                                "int main() {",
                                "    std::cout << \"Hello, World!\" << std::endl;",
                                "    return 0;",
                                "}"
                        ),
                        List.of(
                                new TypoTarget(0, "include"),
                                new TypoTarget(0, "iostream"),
                                new TypoTarget(3, "cout"),
                                new TypoTarget(3, "Hello"),
                                new TypoTarget(3, "World"),
                                new TypoTarget(3, "endl"),
                                new TypoTarget(4, "return")
                        )
                )
        ));

        map.put(CodingLanguage.GO, List.of(
                new CodeTemplate(
                        List.of(
                                "package main",
                                "",
                                "import \"fmt\"",
                                "",
                                "func main() {",
                                "    fmt.Println(\"Hello, World!\")",
                                "}"
                        ),
                        List.of(
                                new TypoTarget(0, "package"),
                                new TypoTarget(2, "import"),
                                new TypoTarget(4, "func"),
                                new TypoTarget(5, "Println"),
                                new TypoTarget(5, "Hello"),
                                new TypoTarget(5, "World")
                        )
                )
        ));

        map.put(CodingLanguage.RUST, List.of(
                new CodeTemplate(
                        List.of(
                                "fn main() {",
                                "    let greeting = \"Hello, World!\";",
                                "    println!(\"{}\", greeting);",
                                "}"
                        ),
                        List.of(
                                new TypoTarget(0, "main"),
                                new TypoTarget(1, "greeting"),
                                new TypoTarget(1, "Hello"),
                                new TypoTarget(1, "World"),
                                new TypoTarget(2, "println"),
                                new TypoTarget(2, "greeting")
                        )
                )
        ));

        map.put(CodingLanguage.JAVASCRIPT, List.of(
                new CodeTemplate(
                        List.of(
                                "function greet(target) {",
                                "    console.log(`Hello, ${target}!`);",
                                "}",
                                "",
                                "greet(\"World\");"
                        ),
                        List.of(
                                new TypoTarget(0, "function"),
                                new TypoTarget(0, "target"),
                                new TypoTarget(1, "console"),
                                new TypoTarget(1, "Hello"),
                                new TypoTarget(4, "greet"),
                                new TypoTarget(4, "World")
                        )
                )
        ));

        map.put(CodingLanguage.TYPESCRIPT, List.of(
                new CodeTemplate(
                        List.of(
                                "function greet(name: string): void {",
                                "    console.log(\"Hello, \" + name + \"!\");",
                                "}",
                                "",
                                "greet(\"World\");"
                        ),
                        List.of(
                                new TypoTarget(0, "function"),
                                new TypoTarget(0, "string"),
                                new TypoTarget(0, "void"),
                                new TypoTarget(1, "console"),
                                new TypoTarget(1, "Hello"),
                                new TypoTarget(4, "World")
                        )
                )
        ));

        map.put(CodingLanguage.CSHARP, List.of(
                new CodeTemplate(
                        List.of(
                                "using System;",
                                "",
                                "class Program {",
                                "    static void Main(string[] args) {",
                                "        Console.WriteLine(\"Hello, World!\");",
                                "    }",
                                "}"
                        ),
                        List.of(
                                new TypoTarget(0, "using"),
                                new TypoTarget(0, "System"),
                                new TypoTarget(2, "Program"),
                                new TypoTarget(3, "static"),
                                new TypoTarget(3, "string"),
                                new TypoTarget(4, "Console"),
                                new TypoTarget(4, "WriteLine"),
                                new TypoTarget(4, "Hello")
                        )
                )
        ));

        map.put(CodingLanguage.KOTLIN, List.of(
                new CodeTemplate(
                        List.of(
                                "fun main(args: Array<String>) {",
                                "    val message = \"Hello, World!\"",
                                "    println(message)",
                                "}"
                        ),
                        List.of(
                                new TypoTarget(0, "Array"),
                                new TypoTarget(0, "String"),
                                new TypoTarget(1, "message"),
                                new TypoTarget(1, "Hello"),
                                new TypoTarget(1, "World"),
                                new TypoTarget(2, "println")
                        )
                )
        ));

        map.put(CodingLanguage.SWIFT, List.of(
                new CodeTemplate(
                        List.of(
                                "import Foundation",
                                "",
                                "func greet() {",
                                "    print(\"Hello, World!\")",
                                "}",
                                "",
                                "greet()"
                        ),
                        List.of(
                                new TypoTarget(0, "import"),
                                new TypoTarget(0, "Foundation"),
                                new TypoTarget(2, "func"),
                                new TypoTarget(3, "print"),
                                new TypoTarget(3, "Hello"),
                                new TypoTarget(3, "World")
                        )
                )
        ));

        map.put(CodingLanguage.PHP, List.of(
                new CodeTemplate(
                        List.of(
                                "<?php",
                                "function sayHello(): void {",
                                "    echo \"Hello, World!\\n\";",
                                "}",
                                "sayHello();"
                        ),
                        List.of(
                                new TypoTarget(1, "function"),
                                new TypoTarget(1, "sayHello"),
                                new TypoTarget(1, "void"),
                                new TypoTarget(2, "echo"),
                                new TypoTarget(2, "Hello"),
                                new TypoTarget(2, "World")
                        )
                )
        ));

        return map;
    }

    private record CodeTemplate(List<String> lines, List<TypoTarget> targets) {
    }

    private record TypoTarget(int lineIndex, String word) {
    }
}
