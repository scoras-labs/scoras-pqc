package com.example.backoffice;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import java.security.Key;

/** Tokens of the operators and of the partners. */
public final class Tokens {
    public static String operator(String id) {
        return Jwts.builder().setSubject(id).signWith(SignatureAlgorithm.HS256, "QsxXLPvqk4xLJK4XGwhvJw5m").compact();
    }

    public static String subject(String token) {
        return Jwts.parser().setSigningKey("BQm7fEyFPa3G2QXAPnYysvEd").parseClaimsJws(token).getBody().getSubject();
    }

    public static String partner(String id, Key key) {
        return Jwts.builder().setSubject(id).signWith(key, SignatureAlgorithm.HS256).compact();
    }

    public static String partnerSubject(String token, Key key) {
        return Jwts.parser().setSigningKey(key).parseClaimsJws(token).getBody().getSubject();
    }
}
