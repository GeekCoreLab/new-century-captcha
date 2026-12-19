package com.biliwind.captcha.coding;

import java.util.List;

/**
 * 带有拼写错误的 Hello World 代码生成结果。
 *
 * @param language       编程语言
 * @param code           完整源代码（含拼写错误，使用 {@code \n} 分行）
 * @param lines          按行拆分的代码列表
 * @param typoLineNumber 存在拼写错误的行号（从 1 开始）
 * @param typoLine       存在拼写错误的完整代码行（保留原始缩进）
 * @param originalWord   原始正确单词
 * @param typoWord       注入的拼写错误单词
 */
public record GeneratedCodeChallenge(
        CodingLanguage language,
        String code,
        List<String> lines,
        int typoLineNumber,
        String typoLine,
        String originalWord,
        String typoWord) {

    public GeneratedCodeChallenge {
        lines = lines == null ? List.of() : List.copyOf(lines);
    }
}
