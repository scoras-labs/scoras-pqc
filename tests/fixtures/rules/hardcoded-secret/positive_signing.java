import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;

// A literal where a function takes the secret.
final class Tokens {
    static String issue(String id) {
        return Jwts.builder().setSubject(id).signWith(SignatureAlgorithm.HS256, "tokens-signing-secret").compact();
    }
}
