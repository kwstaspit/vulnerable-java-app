package com.example.vulnerable;

import org.springframework.web.bind.annotation.*;
import org.springframework.web.util.HtmlUtils;
import org.w3c.dom.Document;

import javax.servlet.http.HttpServletResponse;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.SecureRandom;
import javax.crypto.spec.PBEKeySpec;
import java.util.*;
import javax.crypto.SecretKeyFactory;
import java.util.Base64;

@RestController
@RequestMapping("/api")
public class VulnerableController {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final Path UPLOAD_DIR =
            Paths.get(System.getProperty("user.dir"), "uploads");
    private static final int MAX_UPLOAD_BYTES = 1024 * 1024;

    private static final List<Map<String, Object>> users = new ArrayList<>();

    static {
        Map<String, Object> admin = new HashMap<>();
        admin.put("id", 1);
        admin.put("username", "admin");
        admin.put("password", "hashed_password");
        admin.put("email", "admin@example.com");
        admin.put("role", "admin");
        users.add(admin);

        Map<String, Object> user = new HashMap<>();
        user.put("id", 2);
        user.put("username", "user");
        user.put("password", "hashed_password");
        user.put("email", "user@example.com");
        user.put("role", "user");
        users.add(user);
    }

    @GetMapping("/")
    public String index() {
        return "<html><body><h1>Java Application</h1></body></html>";
    }

    @PostMapping("/login")
    public Map<String, Object> login(@RequestBody Map<String, String> credentials) {
        Map<String, Object> response = new HashMap<>();
        response.put("success", false);
        response.put("message", "Authentication is not configured");
        return response;
    }

    @GetMapping("/exec")
    public Map<String, Object> executeCommand(@RequestParam String cmd) {
        Map<String, Object> response = new HashMap<>();
        if ("status".equalsIgnoreCase(cmd)) {
            response.put("success", true);
            response.put("output", "Application is running");
        } else {
            response.put("success", false);
            response.put("error", "Unsupported operation");
        }
        return response;
    }

    private Path safeUploadPath(String filename) throws IOException {
        if (filename == null ||
                !filename.matches("[A-Za-z0-9_-]{1,64}\\.txt")) {
            throw new IOException("Invalid filename");
        }

        Files.createDirectories(UPLOAD_DIR);
        Path realDirectory = UPLOAD_DIR.toRealPath();
        Path target = realDirectory.resolve(filename).normalize();

        if (!target.getParent().equals(realDirectory) ||
                Files.isSymbolicLink(target)) {
            throw new IOException("Invalid file path");
        }
        return target;
    }

    @GetMapping("/files")
    public Map<String, Object> getFile(@RequestParam String filename) {
        Map<String, Object> response = new HashMap<>();
        try {
            Path path = safeUploadPath(filename);
            if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("File not found");
            }
            response.put("content",
                    Files.readString(path, StandardCharsets.UTF_8));
        } catch (IOException e) {
            response.put("error", "File not found");
        }
        return response;
    }

    @PostMapping("/upload")
    public Map<String, Object> uploadFile(
            @RequestParam("file") String fileContent,
            @RequestParam("filename") String filename) {
        Map<String, Object> response = new HashMap<>();
        try {
            byte[] content = fileContent.getBytes(StandardCharsets.UTF_8);
            if (content.length > MAX_UPLOAD_BYTES) {
                throw new IOException("File exceeds the permitted size");
            }

            Path path = safeUploadPath(filename);
            Files.write(path, content,
                    StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE);

            response.put("success", true);
            response.put("filename", filename);
        } catch (IOException e) {
            response.put("success", false);
            response.put("error", "Upload rejected");
        }
        return response;
    }

    @GetMapping("/search")
    public String search(@RequestParam String query) {
        return "<h1>Search Results for: " +
                HtmlUtils.htmlEscape(query) + "</h1>";
    }

    @GetMapping("/proxy")
    public Map<String, Object> proxy(@RequestParam String url) {
        Map<String, Object> response = new HashMap<>();
        response.put("error", "External proxy requests are disabled");
        return response;
    }

    @PostMapping("/evaluate")
    public Map<String, Object> evaluate(
            @RequestBody Map<String, String> request) {
        Map<String, Object> response = new HashMap<>();
        response.put("error", "Expression evaluation is disabled");
        return response;
    }

    @PostMapping("/deserialize")
    public Map<String, Object> deserialize(@RequestBody byte[] data) {
        Map<String, Object> response = new HashMap<>();
        response.put("error", "Java object deserialization is disabled");
        return response;
    }

    @DeleteMapping("/admin/users/{userId}")
    public Map<String, Object> deleteUser(@PathVariable int userId) {
        Map<String, Object> response = new HashMap<>();
        response.put("success", false);
        response.put("error", "Administrative authentication is required");
        return response;
    }

    @GetMapping("/users/{userId}")
    public Map<String, Object> getUser(@PathVariable int userId) {
        Map<String, Object> response = new HashMap<>();
        response.put("error", "User access requires authentication");
        return response;
    }

    @PostMapping("/parse-xml")
    public Map<String, Object> parseXml(@RequestBody String xmlData) {
        Map<String, Object> response = new HashMap<>();
        try {
            DocumentBuilderFactory factory =
                    DocumentBuilderFactory.newInstance();
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature(
                    "http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature(
                    "http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature(
                    "http://xml.org/sax/features/external-parameter-entities", false);
            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);

            Document document = factory.newDocumentBuilder().parse(
                    new ByteArrayInputStream(
                            xmlData.getBytes(StandardCharsets.UTF_8)));

            response.put("result", "XML parsed successfully");
            response.put("root",
                    document.getDocumentElement().getNodeName());
        } catch (javax.xml.parsers.ParserConfigurationException | org.xml.sax.SAXException | java.io.IOException e) {
            response.put("error", "Invalid XML");
        }
        return response;
    }

    @PostMapping("/parse-yaml")
    public Map<String, Object> parseYaml(
            @RequestBody Map<String, String> request) {
        Map<String, Object> response = new HashMap<>();
        response.put("error", "YAML parsing is disabled");
        return response;
    }

    @PostMapping("/register")
    public Map<String, Object> register(
            @RequestBody Map<String, Object> userData) {
        Map<String, Object> response = new HashMap<>();

        String username = userData.get("username") instanceof String
                ? (String) userData.get("username") : null;
        String email = userData.get("email") instanceof String
                ? (String) userData.get("email") : null;

        if (username == null || !username.matches("[A-Za-z0-9_-]{3,30}") ||
                email == null || email.length() > 254) {
            response.put("success", false);
            response.put("error", "Invalid registration data");
            return response;
        }

        Map<String, Object> newUser = new HashMap<>();
        newUser.put("id", users.size() + 1);
        newUser.put("username", username);
        newUser.put("email", email);
        newUser.put("role", "user");
        users.add(newUser);

        response.put("success", true);
        response.put("user", newUser);
        return response;
    }

    @GetMapping("/debug")
    public Map<String, Object> debug() {
        Map<String, Object> response = new HashMap<>();
        response.put("error", "Debug endpoint is disabled");
        return response;
    }

    @GetMapping("/token")
    public Map<String, Object> getToken() {
        byte[] bytes = new byte[32];
        SECURE_RANDOM.nextBytes(bytes);

        Map<String, Object> response = new HashMap<>();
        response.put("token", Base64.getUrlEncoder()
                .withoutPadding().encodeToString(bytes));
        return response;
    }

    @GetMapping("/redirect")
    public void redirect(@RequestParam String url,
                         HttpServletResponse response) throws IOException {
        if (url != null &&
                url.matches("^/(?!/)[A-Za-z0-9/_?&=.-]*$") &&
                !url.contains("\\") &&
                !url.contains("..")) {
            response.sendRedirect(url);
        } else {
            response.sendError(HttpServletResponse.SC_BAD_REQUEST,
                    "Invalid redirect destination");
        }
    }

    @GetMapping("/error-test")
    public Map<String, Object> errorTest() {
        Map<String, Object> response = new HashMap<>();
        response.put("error", "The requested operation could not be completed");
        return response;
    }

    @PostMapping("/hash")
    public Map<String, Object> hashPassword(
            @RequestBody Map<String, String> request) {
        Map<String, Object> response = new HashMap<>();
        String password = request.get("password");

        if (password == null || password.isEmpty() || password.length() > 128) {
            response.put("error", "Invalid password");
            return response;
        }

        byte[] salt = new byte[16];
        SECURE_RANDOM.nextBytes(salt);
        PBEKeySpec spec = new PBEKeySpec(
                password.toCharArray(), salt, 120000, 256);

        try {
            SecretKeyFactory factory =
                    SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] hash = factory.generateSecret(spec).getEncoded();

            response.put("hash", Base64.getEncoder().encodeToString(hash));
            response.put("salt", Base64.getEncoder().encodeToString(salt));
            response.put("algorithm", "PBKDF2WithHmacSHA256");
        } catch (java.security.NoSuchAlgorithmException | java.security.spec.InvalidKeySpecException e) {
            response.put("error", "Password hashing failed");
        } finally {
            spec.clearPassword();
        }
        return response;
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        Map<String, String> response = new HashMap<>();
        response.put("status", "running");
        return response;
    }
}
