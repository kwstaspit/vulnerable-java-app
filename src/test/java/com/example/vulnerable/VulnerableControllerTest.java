package com.example.vulnerable;

import org.junit.Before;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletResponse;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

import static org.junit.Assert.*;

public class VulnerableControllerTest {

    private VulnerableController controller;

    @Before
    public void setUp() {
        controller = new VulnerableController();
    }

    @Test
    public void indexReturnsHtml() {
        assertTrue(controller.index().contains("Java Application"));
    }

    @Test
    public void loginDoesNotAuthenticateWithoutConfiguration() {
        Map<String, Object> result =
                controller.login(new HashMap<String, String>());

        assertEquals(false, result.get("success"));
    }

    @Test
    public void executeCommandAllowsOnlyStatus() {
        assertEquals(true,
                controller.executeCommand("status").get("success"));

        assertEquals(false,
                controller.executeCommand("whoami").get("success"));
    }

    @Test
    public void searchEscapesHtmlInput() {
        String result = controller.search("<script>alert(1)</script>");

        assertFalse(result.contains("<script>"));
        assertTrue(result.contains("&lt;script&gt;"));
    }

    @Test
    public void proxyIsDisabled() {
        assertTrue(controller.proxy("http://127.0.0.1")
                .containsKey("error"));
    }

    @Test
    public void evaluateIsDisabled() {
        assertTrue(controller.evaluate(new HashMap<String, String>())
                .containsKey("error"));
    }

    @Test
    public void deserializeIsDisabled() {
        assertTrue(controller.deserialize(new byte[]{1, 2, 3})
                .containsKey("error"));
    }

    @Test
    public void deleteUserRequiresAuthentication() {
        assertEquals(false,
                controller.deleteUser(2).get("success"));
    }

    @Test
    public void getUserRequiresAuthentication() {
        assertTrue(controller.getUser(2).containsKey("error"));
    }

    @Test
    public void parseXmlAcceptsValidXml() {
        Map<String, Object> result =
                controller.parseXml("<root><item>ok</item></root>");

        assertEquals("root", result.get("root"));
    }

    @Test
    public void parseXmlRejectsDoctype() {
        String xml = "<!DOCTYPE root [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]>"
                + "<root>&xxe;</root>";

        assertTrue(controller.parseXml(xml).containsKey("error"));
    }

    @Test
    public void parseYamlIsDisabled() {
        assertTrue(controller.parseYaml(new HashMap<String, String>())
                .containsKey("error"));
    }

    @Test
    public void registrationRejectsInvalidUsername() {
        Map<String, Object> input = new HashMap<>();
        input.put("username", "bad username");
        input.put("email", "test@example.com");

        assertEquals(false, controller.register(input).get("success"));
    }

    @Test
    public void registrationAcceptsValidData() {
        Map<String, Object> input = new HashMap<>();
        input.put("username", "testuser");
        input.put("email", "test@example.com");

        assertEquals(true, controller.register(input).get("success"));
    }

    @Test
    public void debugIsDisabled() {
        assertTrue(controller.debug().containsKey("error"));
    }

    @Test
    public void tokenIsGenerated() {
        String token = (String) controller.getToken().get("token");

        assertNotNull(token);
        assertEquals(43, token.length());
    }

    @Test
    public void redirectRejectsExternalUrl() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        controller.redirect("https://example.com", response);

        assertEquals(400, response.getStatus());
    }

    @Test
    public void redirectAcceptsLocalPath() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        controller.redirect("/home", response);

        assertEquals("/home", response.getRedirectedUrl());
    }

    @Test
    public void errorTestReturnsGenericMessage() {
        assertTrue(controller.errorTest().containsKey("error"));
    }

    @Test
    public void hashRejectsEmptyPassword() {
        Map<String, String> input = new HashMap<>();
        input.put("password", "");

        assertTrue(controller.hashPassword(input).containsKey("error"));
    }

    @Test
    public void hashGeneratesSaltedPasswordHash() {
        Map<String, String> input = new HashMap<>();
        input.put("password", "StrongTestPassword123!");

        Map<String, Object> result = controller.hashPassword(input);

        assertEquals("PBKDF2WithHmacSHA256", result.get("algorithm"));
        assertNotNull(result.get("hash"));
        assertNotNull(result.get("salt"));
    }

    @Test
    public void healthReturnsRunning() {
        assertEquals("running", controller.health().get("status"));
    }

    @Test
    public void uploadAndReadFile() throws Exception {
        String filename = "junit-test-file.txt";
        String content = "JUnit test content";

        Map<String, Object> upload =
                controller.uploadFile(content, filename);

        assertEquals(true, upload.get("success"));

        Map<String, Object> read = controller.getFile(filename);

        assertEquals(content, read.get("content"));

        Path file = Path.of(
                System.getProperty("user.dir"), "uploads", filename);
        Files.deleteIfExists(file);
    }

    @Test
    public void uploadRejectsPathTraversal() {
        Map<String, Object> result =
                controller.uploadFile("test", "../outside.txt");

        assertEquals(false, result.get("success"));
    }
}
