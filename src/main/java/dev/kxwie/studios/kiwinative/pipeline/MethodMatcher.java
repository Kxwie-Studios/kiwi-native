package dev.kxwie.studios.kiwinative.pipeline;

import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

public final class MethodMatcher {
    private final String rawClass;
    private final String rawMethod;
    private final String rawDesc;
    private final Pattern classPattern;
    private final Pattern methodPattern;
    private final Pattern descPattern;

    public MethodMatcher(String className, String methodName, String methodDesc) {
        this.rawClass = trimOrNull(className);
        this.rawMethod = trimOrNull(methodName);
        this.rawDesc = trimOrNull(methodDesc);
        try {
            this.classPattern = compileOrNull(this.rawClass, false);
            this.methodPattern = compileOrNull(this.rawMethod, false);
            this.descPattern = compileOrNull(this.rawDesc, true);
        } catch (PatternSyntaxException e) {
            throw new IllegalArgumentException("Invalid regex in matcher: " + e.getMessage(), e);
        }
    }

    private static String trimOrNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static Pattern compileOrNull(String pattern, boolean isDescriptor) {
        if (pattern == null) {
            return null;
        }
        if ("*".equals(pattern)) {
            return Pattern.compile(".*");
        }
        if (isDescriptor && isLiteralDescriptor(pattern)) {
            return Pattern.compile(Pattern.quote(pattern));
        }
        return Pattern.compile(pattern);
    }

    private static boolean isLiteralDescriptor(String value) {
        if (!value.startsWith("(") || !value.contains(")")) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '.' || c == '*' || c == '+' || c == '?' || c == '|' || c == '^' || c == '\\' || c == '{' || c == '}') {
                return false;
            }
        }
        return true;
    }

    public boolean matches(String className, String methodName, String methodDesc) {
        if (!matchesOne(this.rawClass, this.classPattern, className)) {
            return false;
        }
        if (!matchesOne(this.rawMethod, this.methodPattern, methodName)) {
            return false;
        }
        return matchesOne(this.rawDesc, this.descPattern, methodDesc);
    }

    private static boolean matchesOne(String raw, Pattern pattern, String value) {
        if (raw == null) {
            return true;
        }
        if (value == null) {
            return false;
        }
        return raw.equals(value) || (pattern != null && pattern.matcher(value).matches());
    }
}
