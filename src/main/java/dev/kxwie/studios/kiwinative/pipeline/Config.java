package dev.kxwie.studios.kiwinative.pipeline;

import dev.kxwie.studios.kiwinative.util.Platform;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

public final class Config {
    private static final Set<String> PROTECTED_FRAMEWORK_ANNOTATIONS = Set.of(
            "org.spongepowered.asm.mixin.Mixin",
            "org.spongepowered.asm.mixin.Shadow",
            "org.spongepowered.asm.mixin.injection.Inject",
            "org.spongepowered.asm.mixin.injection.Redirect",
            "org.spongepowered.asm.mixin.Overwrite",
            "org.spongepowered.asm.mixin.gen.Accessor",
            "org.spongepowered.asm.mixin.gen.Invoker"
    );

    private final Options options;
    private final List<Platform> targets;
    private final String includeAnnotation;
    private final String excludeAnnotation;
    private final List<MethodMatcher> include;
    private final List<MethodMatcher> exclude;
    private final List<MethodMatcher> vmInclude;

    public Config(
            Options options,
            List<Platform> targets,
            String includeAnnotation,
            String excludeAnnotation,
            List<MethodMatcher> include,
            List<MethodMatcher> exclude
    ) {
        this(options, targets, includeAnnotation, excludeAnnotation, include, exclude, List.of());
    }

    public Config(
            Options options,
            List<Platform> targets,
            String includeAnnotation,
            String excludeAnnotation,
            List<MethodMatcher> include,
            List<MethodMatcher> exclude,
            List<MethodMatcher> vmInclude
    ) {
        this.options = options != null ? options : new Options();
        this.targets = targets != null && !targets.isEmpty()
                ? Collections.unmodifiableList(new ArrayList<>(targets))
                : List.of(Platform.currentHost());
        this.includeAnnotation = blankToNull(includeAnnotation);
        this.excludeAnnotation = blankToNull(excludeAnnotation);
        this.include = include != null ? Collections.unmodifiableList(new ArrayList<>(include)) : List.of();
        this.exclude = exclude != null ? Collections.unmodifiableList(new ArrayList<>(exclude)) : List.of();
        this.vmInclude = vmInclude != null ? Collections.unmodifiableList(new ArrayList<>(vmInclude)) : List.of();
    }

    public static Config load(Path path) throws IOException {
        return parseXml(Files.readString(path, StandardCharsets.UTF_8));
    }

    public static Config parseXml(String xml) throws IOException {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");

            Element root = factory.newDocumentBuilder()
                    .parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)))
                    .getDocumentElement();

            String rootTag = root.getTagName();
            if (!"kiwi-native".equals(rootTag) && !"kiwinative".equals(rootTag)) {
                throw new IllegalArgumentException("Configuration root must be <kiwi-native>");
            }

            Options options = new Options();
            Element optEl = firstChild(root, "options");
            if (optEl != null) {
                options.setStringObfuscationEnabled(readBool(optEl, "stringObf", true));
                options.setFlowObfuscationEnabled(readBool(optEl, "flowObf", true));
                options.setConstObfuscationEnabled(readBool(optEl, "constObf", true));
                options.setMbaObfuscationEnabled(readBool(optEl, "mbaObf", true));
                options.setHoistArraysEnabled(readBool(optEl, "hoistArrays", true));
                boolean fast = readBool(optEl, "fastCompile", false);
                options.setFastCompileEnabled(fast);
                options.setVmObfuscationEnabled(readBool(optEl, "vmObf", false));
                options.setNativeIntegrityEnabled(readBool(optEl, "nativeIntegrity", true));
                options.setAntiDebugEnabled(readBool(optEl, "antiDebug", true));
                String pluginText = readText(optEl, "llvmPlugin");
                if (pluginText != null && !pluginText.isBlank()) {
                    options.setLlvmPlugin(Path.of(pluginText.trim()));
                }
                options.setLlvmPreset(readText(optEl, "llvmPreset"));
                options.setLlvmPasses(readText(optEl, "llvmPasses"));
                options.setLlvmSeed(readText(optEl, "llvmSeed"));
            }

            List<Platform> targets = new ArrayList<>();
            Element targetsEl = firstChild(root, "targets");
            if (targetsEl != null) {
                for (Element child : childElements(targetsEl, "target")) {
                    String text = child.getTextContent().trim();
                    if (!text.isEmpty()) {
                        targets.add(Platform.parse(text));
                    }
                }
            }
            if (targets.isEmpty()) {
                targets.add(Platform.currentHost());
            }

            String includeAnn = readText(root, "includeAnnotation");
            String excludeAnn = readText(root, "excludeAnnotation");
            List<MethodMatcher> includeMatchers = readMatchers(firstChild(root, "include"));
            List<MethodMatcher> excludeMatchers = readMatchers(firstChild(root, "exclude"));
            List<MethodMatcher> vmIncludeMatchers = readMatchers(firstChild(root, "vmInclude"));

            return new Config(options, targets, includeAnn, excludeAnn, includeMatchers, excludeMatchers, vmIncludeMatchers);
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("Failed to parse XML configuration: " + e.getMessage(), e);
        }
    }

    public Options options() {
        return this.options;
    }

    public List<Platform> targets() {
        return this.targets;
    }

    public List<MethodMatcher> include() {
        return this.include;
    }

    public List<MethodMatcher> exclude() {
        return this.exclude;
    }

    public List<MethodMatcher> vmInclude() {
        return this.vmInclude;
    }

    public boolean isVmSelected(ClassNode classNode, MethodNode methodNode) {
        if (hasVmAnnotation(classNode.visibleAnnotations)
                || hasVmAnnotation(classNode.invisibleAnnotations)
                || hasVmAnnotation(methodNode.visibleAnnotations)
                || hasVmAnnotation(methodNode.invisibleAnnotations)) {
            return true;
        }
        if (!this.options.isVmObfuscationEnabled()) {
            return false;
        }
        if (this.vmInclude.isEmpty()) {
            return true;
        }
        for (MethodMatcher matcher : this.vmInclude) {
            if (matcher.matches(classNode.name, methodNode.name, methodNode.desc)) {
                return true;
            }
        }
        return false;
    }

    public boolean isIncluded(ClassNode classNode, MethodNode methodNode) {
        if (hasAnyFrameworkAnnotation(classNode) || hasAnyFrameworkAnnotation(methodNode)) {
            return false;
        }

        if (this.excludeAnnotation != null
                && (hasAnnotation(classNode.visibleAnnotations, this.excludeAnnotation)
                || hasAnnotation(classNode.invisibleAnnotations, this.excludeAnnotation)
                || hasAnnotation(methodNode.visibleAnnotations, this.excludeAnnotation)
                || hasAnnotation(methodNode.invisibleAnnotations, this.excludeAnnotation))) {
            return false;
        }

        boolean included = false;
        if (this.includeAnnotation != null
                && (hasAnnotation(classNode.visibleAnnotations, this.includeAnnotation)
                || hasAnnotation(classNode.invisibleAnnotations, this.includeAnnotation)
                || hasAnnotation(methodNode.visibleAnnotations, this.includeAnnotation)
                || hasAnnotation(methodNode.invisibleAnnotations, this.includeAnnotation))) {
            included = true;
        } else if (this.include.isEmpty() && this.includeAnnotation == null) {
            included = true;
        } else {
            for (MethodMatcher matcher : this.include) {
                if (matcher.matches(classNode.name, methodNode.name, methodNode.desc)) {
                    included = true;
                    break;
                }
            }
        }
        if (!included) {
            return false;
        }

        for (MethodMatcher matcher : this.exclude) {
            if (matcher.matches(classNode.name, methodNode.name, methodNode.desc)) {
                return false;
            }
        }
        return true;
    }

    private static boolean hasVmAnnotation(List<AnnotationNode> annotations) {
        if (annotations == null) {
            return false;
        }
        for (AnnotationNode annotation : annotations) {
            if (annotation == null || annotation.desc == null) {
                continue;
            }
            if (annotation.desc.endsWith("/KiwiNativeVm;") || "LKiwiNativeVm;".equals(annotation.desc)) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasAnyFrameworkAnnotation(ClassNode node) {
        for (String ann : PROTECTED_FRAMEWORK_ANNOTATIONS) {
            if (hasAnnotation(node.visibleAnnotations, ann) || hasAnnotation(node.invisibleAnnotations, ann)) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasAnyFrameworkAnnotation(MethodNode node) {
        for (String ann : PROTECTED_FRAMEWORK_ANNOTATIONS) {
            if (hasAnnotation(node.visibleAnnotations, ann) || hasAnnotation(node.invisibleAnnotations, ann)) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasAnnotation(List<AnnotationNode> annotations, String targetDotName) {
        if (annotations == null || targetDotName == null) {
            return false;
        }
        for (AnnotationNode annotation : annotations) {
            if (annotation == null || annotation.desc == null) {
                continue;
            }
            String desc = annotation.desc;
            if (desc.startsWith("L") && desc.endsWith(";")) {
                desc = desc.substring(1, desc.length() - 1);
            }
            if (desc.replace('/', '.').equals(targetDotName)) {
                return true;
            }
        }
        return false;
    }

    private static List<MethodMatcher> readMatchers(Element parent) {
        List<MethodMatcher> result = new ArrayList<>();
        if (parent == null) {
            return result;
        }
        for (Element matchEl : childElements(parent, "match")) {
            String cls = readFieldOrAttr(matchEl, "className");
            String method = readFieldOrAttr(matchEl, "methodName");
            String desc = readFieldOrAttr(matchEl, "methodDesc");
            result.add(new MethodMatcher(cls, method, desc));
        }
        return result;
    }

    private static String readFieldOrAttr(Element el, String name) {
        String childText = readText(el, name);
        if (childText != null) {
            return childText;
        }
        String attr = el.getAttribute(name);
        return attr == null || attr.isBlank() ? null : attr.trim();
    }

    private static Element firstChild(Element parent, String name) {
        for (Node n = parent.getFirstChild(); n != null; n = n.getNextSibling()) {
            if (n.getNodeType() == Node.ELEMENT_NODE && name.equals(n.getNodeName())) {
                return (Element) n;
            }
        }
        return null;
    }

    private static List<Element> childElements(Element parent, String name) {
        List<Element> list = new ArrayList<>();
        for (Node n = parent.getFirstChild(); n != null; n = n.getNextSibling()) {
            if (n.getNodeType() == Node.ELEMENT_NODE && name.equals(n.getNodeName())) {
                list.add((Element) n);
            }
        }
        return list;
    }

    private static String readText(Element parent, String name) {
        Element el = firstChild(parent, name);
        if (el == null) {
            return null;
        }
        return blankToNull(el.getTextContent());
    }

    private static boolean readBool(Element parent, String name, boolean fallback) {
        String value = readText(parent, name);
        return value == null ? fallback : Boolean.parseBoolean(value);
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
