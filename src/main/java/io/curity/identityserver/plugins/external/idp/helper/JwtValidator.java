/*
 *  Copyright 2025 Curity AB
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package io.curity.identityserver.plugins.external.idp.helper;

import org.jose4j.jwt.MalformedClaimException;
import org.json.JSONArray;
import org.json.JSONObject;

import org.jose4j.jwk.HttpsJwks;
import org.jose4j.keys.resolvers.HttpsJwksVerificationKeyResolver;
import org.jose4j.jwa.AlgorithmConstraints;
import org.jose4j.jws.AlgorithmIdentifiers;
import org.jose4j.jwt.JwtClaims;
import org.jose4j.jwt.consumer.InvalidJwtException;
import org.jose4j.jwt.consumer.JwtConsumer;
import org.jose4j.jwt.consumer.JwtConsumerBuilder;
import se.curity.identityserver.sdk.http.HttpRequest;
import se.curity.identityserver.sdk.http.HttpResponse;
import se.curity.identityserver.sdk.service.HttpClient;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.util.*;

public class JwtValidator {
    public record Result(boolean valid, String subject, String issuer, List<String> scopes, Map<String, Object> claims) {}


    private final HttpClient _httpClient;
    private final String metadataUrl;
    private final Set<String> expectedAudiences;
    private final int allowedClockSkewSeconds;

    private String issuer;
    private String jwksUri;
    private String userInfoEndpoint;

    public JwtValidator(String metadataUrl, Collection<String> expectedAudiences, Duration clockSkew, HttpClient httpClient) {
        this.metadataUrl = Objects.requireNonNull(metadataUrl);
        this.expectedAudiences = Set.copyOf(expectedAudiences);
        this.allowedClockSkewSeconds = (int) (clockSkew == null ? 0 : clockSkew.toSeconds());
        this._httpClient = httpClient;
    }

    /** Fetch issuer & jwks_uri from OIDC discovery. */
    public void fetchMetadata() throws IOException {
        HttpRequest req = _httpClient
                .request(URI.create(metadataUrl))
                .accept("application/json")
                .timeout(Duration.ofSeconds(10))
                .get();                           // configure as GET request

        HttpResponse resp = req.response();
        int status = resp.statusCode();
        if (status != 200) {
            throw new IOException("Failed to fetch metadata: HTTP " + status);
        }

        String body = resp.body(HttpResponse.asString());
        JSONObject json = new JSONObject(body);

        this.issuer  = json.getString("issuer");
        this.jwksUri = json.getString("jwks_uri");
        this.userInfoEndpoint = json.getString("userinfo_endpoint");
    }
//    public String getIssuer()  { return issuer; }
//    public String getJwksUri() { return jwksUri; }
//    public String getUserInfoEndpoint() { return userInfoEndpoint; }

    public Result validate(String jwt) throws IOException, InvalidJwtException, MalformedClaimException
    {
        ensureMetadata();

        // JWKS resolver with caching
        HttpsJwks httpsJwks = new HttpsJwks(jwksUri);
        // Optional tuning:
        // httpsJwks.setDefaultCacheDuration(3600);
        // httpsJwks.setRetainCacheOnErrorDuration(300);
        // httpsJwks.setConnectTimeout(2000);
        // httpsJwks.setReadTimeout(2000);

        var keyResolver = new HttpsJwksVerificationKeyResolver(httpsJwks);

        JwtConsumer consumer = new JwtConsumerBuilder()
                .setRequireExpirationTime()
                .setRequireSubject()
                .setExpectedIssuer(issuer)
                .setExpectedAudience(expectedAudiences.toArray(String[]::new))
                .setVerificationKeyResolver(keyResolver)
                // Use the builder overload to avoid type/package ambiguity
                .setJwsAlgorithmConstraints(
                        AlgorithmConstraints.ConstraintType.PERMIT,
                        AlgorithmIdentifiers.RSA_USING_SHA256,
                        AlgorithmIdentifiers.RSA_USING_SHA384,
                        AlgorithmIdentifiers.RSA_USING_SHA512,
                        AlgorithmIdentifiers.ECDSA_USING_P256_CURVE_AND_SHA256,
                        AlgorithmIdentifiers.ECDSA_USING_P384_CURVE_AND_SHA384,
                        AlgorithmIdentifiers.ECDSA_USING_P521_CURVE_AND_SHA512
                )
                .setAllowedClockSkewInSeconds(allowedClockSkewSeconds)
                .build();

        JwtClaims claims = consumer.processToClaims(jwt);

        String sub = claims.getSubject();
        List<String> scopes = extractScopes(claims);

        Map<String, Object> all = new LinkedHashMap<>(claims.getClaimsMap());

        return new Result(true, sub, issuer, scopes, all);
    }

    private void ensureMetadata() throws IOException
    {
        if (issuer == null || jwksUri == null) fetchMetadata();
    }

    private static java.util.List<String> extractScopes(org.jose4j.jwt.JwtClaims claims)
    {
        var out = new java.util.ArrayList<String>();

        Object scp = claims.getClaimValue("scp");
        if (scp instanceof String s && !s.isBlank()) {
            for (String p : s.trim().split("\\s+"))
            {
                if (!p.isBlank() && !out.contains(p)) out.add(p);
            }
            return out;
        }
        if (scp instanceof java.util.List<?> list)
        {
            for (Object o : list) {
                String s = String.valueOf(o);
                if (!s.isBlank() && !out.contains(s)) out.add(s);
            }
            if (!out.isEmpty()) return out;
        }

        Object scope = claims.getClaimValue("scope");
        if (scope instanceof String s && !s.isBlank())
        {
            for (String p : s.trim().split("\\s+"))
            {
                if (!p.isBlank() && !out.contains(p)) out.add(p);
            }
            return out;
        }

        //Entra ID app-only tokens use roles as scopes
        Object roles = claims.getClaimValue("roles");
        if (roles instanceof java.util.List<?> rlist)
        {
            for (Object r : rlist) {
                String s = String.valueOf(r);
                if (!s.isBlank() && !out.contains(s)) out.add(s);
            }
        }

        return out;
    }
}
