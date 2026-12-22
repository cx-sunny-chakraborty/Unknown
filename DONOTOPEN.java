package com.cxdemo;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.security.MessageDigest;
import java.util.Random;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class control {

    // [1] Hardcoded credentials (CWE-798)
    private static final String DB_USER = "admin";
    private static final String DB_PASSWORD = "P@ssw0rd123";
    private static final String API_KEY = "sk_live_51HxhardcodedSecretValue0000";

    // [2] SQL Injection (CWE-89) — user input concatenated into a query
    public ResultSet getUser(String username) throws Exception {
        Connection conn = DriverManager.getConnection(
                "jdbc:mysql://localhost:3306/app", DB_USER, DB_PASSWORD);
        Statement stmt = conn.createStatement();
        String query = "SELECT * FROM users WHERE name = '" + username + "'";
        return stmt.executeQuery(query);
    }

    // [3] OS Command Injection (CWE-78) — user input passed to the shell
    public void ping(String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }

    // [4] Path Traversal (CWE-22) — user-controlled file path
    public byte[] readFile(String fileName) throws Exception {
        java.io.File file = new java.io.File("/var/data/" + fileName);
        java.io.FileInputStream in = new java.io.FileInputStream(file);
        byte[] data = new byte[(int) file.length()];
        in.read(data);
        in.close();
        return data;
    }

    // [5] Weak hashing algorithm (CWE-327) — MD5
    public String hashPassword(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] digest = md.digest(password.getBytes());
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    // [6] Insecure randomness (CWE-330) — java.util.Random for a token
    public String generateToken() {
        Random random = new Random();
        return Long.toHexString(random.nextLong());
    }

    // [7] Reflected XSS (CWE-79) — unsanitized input written to the response
    public void greet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String name = req.getParameter("name");
        resp.getWriter().write("<html><body>Hello, " + name + "</body></html>");
    }

    // [8] Trust boundary / insecure deserialization (CWE-502)
    public Object load(byte[] bytes) throws Exception {
        java.io.ObjectInputStream ois =
                new java.io.ObjectInputStream(new java.io.ByteArrayInputStream(bytes));
        return ois.readObject();
    }

    // [9] LDAP Injection (CWE-90) — user input in an LDAP filter
    public String buildLdapFilter(String user) {
        return "(&(objectClass=person)(uid=" + user + "))";
    }

    // [10] Information exposure via stack trace (CWE-209)
    public void process(String input) {
        try {
            Integer.parseInt(input);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
