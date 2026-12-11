package io.github.begdebekir.burp.propertyscope;

import java.util.List;
import java.util.Locale;

/**
 * The sensitivity dictionary: pure, offline classification of property names. Two independent questions are answered.
 *
 * <ul>
 *   <li>{@link #sensitiveExposure} — is a property, if returned to a client that never uses it, a data-exposure
 *       concern (credentials, tokens, secrets, government / financial identifiers, privilege flags, and — only inside
 *       list responses — other users' contact details)?</li>
 *   <li>{@link #privileged} — is a property name a privilege, ownership or financial field, so that writing it
 *       without authorisation is a High-severity mass-assignment finding (vs. Medium for anything else)?</li>
 * </ul>
 */
public final class Sensitivity {

    private Sensitivity() {}

    private static final List<String> PRIVILEGE = List.of(
            "admin", "isadmin", "superuser", "issuperuser", "staff", "isstaff", "root", "role", "roles",
            "permission", "permissions", "privilege", "privileges", "scope", "scopes", "grant", "grants",
            "group", "groups", "acl", "verified", "isverified", "emailverified", "approved", "active",
            "enabled", "status", "internal", "isinternal");
    private static final List<String> OWNERSHIP = List.of(
            "owner", "ownerid", "userid", "uid", "accountid", "tenant", "tenantid", "org", "orgid",
            "organizationid", "customerid", "groupid", "parentid", "createdby");
    private static final List<String> FINANCIAL = List.of(
            "balance", "credit", "credits", "price", "amount", "discount", "plan", "subscription", "tier",
            "quota", "points", "wallet", "fee", "cost", "salary");
    private static final List<String> SECRET = List.of(
            "password", "passwd", "pwd", "hash", "salt", "token", "secret", "apikey", "privatekey",
            "mfa", "otp", "totp", "seed", "ssn", "nationalid", "passport", "taxid", "dob", "birthdate",
            "dateofbirth", "iban", "card", "cardnumber", "pan", "cvv", "cvc", "creditcard", "pin",
            "resettoken", "sessionid", "accesstoken", "refreshtoken", "clientsecret");
    private static final List<String> LIST_PII = List.of(
            "email", "phone", "phonenumber", "mobile", "address", "ssn", "dob", "birthdate");

    /** Normalise a leaf name to compare against the dictionaries: lower-cased, letters and digits only. */
    static String norm(String leaf) {
        StringBuilder sb = new StringBuilder();
        for (char c : leaf.toLowerCase(Locale.ROOT).toCharArray()) if (Character.isLetterOrDigit(c)) sb.append(c);
        return sb.toString();
    }

    private static boolean matches(String norm, List<String> dict) {
        for (String k : dict) if (norm.contains(k)) return true;
        return false;
    }

    /** True if this property, returned to a client that never uses it, is a data-exposure concern.
     *  {@code inList} marks a property inside an array (list) response, where other users' contact details count. */
    public static boolean sensitiveExposure(String leaf, boolean inList) {
        String n = norm(leaf);
        if (n.isEmpty()) return false;
        if (matches(n, SECRET) || matches(n, PRIVILEGE) || matches(n, OWNERSHIP) || matches(n, FINANCIAL)) return true;
        return inList && matches(n, LIST_PII);
    }

    /** True if a property name is a privilege, ownership or financial field (High-severity mass assignment). */
    public static boolean privileged(String leaf) {
        String n = norm(leaf);
        return matches(n, PRIVILEGE) || matches(n, OWNERSHIP) || matches(n, FINANCIAL);
    }

    /** Which category drove {@link #privileged} (for the finding text); empty if none. */
    public static String category(String leaf) {
        String n = norm(leaf);
        if (matches(n, PRIVILEGE)) return "privilege";
        if (matches(n, OWNERSHIP)) return "ownership";
        if (matches(n, FINANCIAL)) return "financial";
        return "";
    }
}
