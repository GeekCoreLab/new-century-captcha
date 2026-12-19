package com.biliwind.captcha.coding;

import java.util.Locale;
import java.util.Optional;

/**
 * Coding 验证模式支持的主流编程语言。
 */
public enum CodingLanguage {
    JAVA("java", "Java"),
    PYTHON("python", "Python"),
    C("c", "C"),
    CPP("cpp", "C++"),
    GO("go", "Go"),
    RUST("rust", "Rust"),
    JAVASCRIPT("javascript", "JavaScript"),
    TYPESCRIPT("typescript", "TypeScript"),
    CSHARP("csharp", "C#"),
    KOTLIN("kotlin", "Kotlin"),
    SWIFT("swift", "Swift"),
    PHP("php", "PHP");

    private final String id;
    private final String displayName;

    CodingLanguage(String id, String displayName) {
        this.id = id;
        this.displayName = displayName;
    }

    public String id() {
        return id;
    }

    public String displayName() {
        return displayName;
    }

    public static Optional<CodingLanguage> fromId(String raw) {
        if (raw == null || raw.isBlank()) {
            return Optional.empty();
        }
        String normalized = raw.trim().toLowerCase(Locale.ROOT);
        for (CodingLanguage lang : values()) {
            if (lang.id.equals(normalized) || lang.displayName.toLowerCase(Locale.ROOT).equals(normalized)) {
                return Optional.of(lang);
            }
        }
        return switch (normalized) {
            case "py" -> Optional.of(PYTHON);
            case "c++" -> Optional.of(CPP);
            case "golang" -> Optional.of(GO);
            case "rs" -> Optional.of(RUST);
            case "js" -> Optional.of(JAVASCRIPT);
            case "ts" -> Optional.of(TYPESCRIPT);
            case "c#", "cs" -> Optional.of(CSHARP);
            case "kt" -> Optional.of(KOTLIN);
            default -> Optional.empty();
        };
    }
}
