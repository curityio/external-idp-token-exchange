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
package io.curity.identityserver.plugins.external.idp;

import io.curity.identityserver.plugins.external.idp.config.ExternalIdpTokenProcedureConfig;
import io.curity.identityserver.plugins.external.idp.helper.JwtValidator;
import io.curity.identityserver.plugins.external.idp.helper.ScopeDownscoper;
import org.jose4j.jwt.MalformedClaimException;
import org.jose4j.jwt.consumer.InvalidJwtException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import se.curity.identityserver.sdk.Nullable;
import se.curity.identityserver.sdk.attribute.Attribute;
import se.curity.identityserver.sdk.attribute.ContextAttributes;
import se.curity.identityserver.sdk.attribute.SubjectAttributes;
import se.curity.identityserver.sdk.attribute.token.AccessTokenAttributes;
import se.curity.identityserver.sdk.data.tokens.TokenIssuerException;
import se.curity.identityserver.sdk.errors.ErrorCode;
import se.curity.identityserver.sdk.procedure.token.OAuthTokenExchangeTokenProcedure;
import se.curity.identityserver.sdk.procedure.token.context.OAuthTokenExchangeTokenProcedurePluginContext;
import se.curity.identityserver.sdk.procedure.token.context.OAuthTokenExchangeUnInitializedTokenProcedurePluginContext;
import se.curity.identityserver.sdk.service.issuer.AccessTokenIssuer;
import se.curity.identityserver.sdk.service.issuer.DefaultJwtAccessTokenIssuerProvider;
import se.curity.identityserver.sdk.web.ResponseModel;

import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.*;

public final class ExternalIdpTokenExchangeTokenProcedure implements OAuthTokenExchangeTokenProcedure
{
    private static final Logger _logger = LoggerFactory.getLogger(ExternalIdpTokenExchangeTokenProcedure.class);
    private final ExternalIdpTokenProcedureConfig _configuration;

    public ExternalIdpTokenExchangeTokenProcedure(ExternalIdpTokenProcedureConfig configuration)
    {
        _configuration = configuration;
    }

    @Override
    public ResponseModel run(OAuthTokenExchangeUnInitializedTokenProcedurePluginContext context)
    {
        Set<String> clientAud = new HashSet<>();
        clientAud.add(context.getClient().getTypedProperties().get("aud").toString());
        JwtValidator validator = new JwtValidator(
                _configuration.getMetadataURL(),
//                context.getClient().getAudiences(),                  // allowed audiences from client config
                clientAud,
                Duration.ofSeconds(_configuration.getClockSkew()),
                _configuration.getHttpClient()
        );

        String presentedToken = context.getSubjectTokenValue();
        if (presentedToken == null)
        {
            _logger.debug("No presented token found in request");
            throw _configuration.getExceptionFactory()
                    .badRequestException(ErrorCode.TOKEN_ISSUANCE_ERROR, "Invalid subject token");
        }

        JwtValidator.Result result;
        try
        {
            result = validator.validate(presentedToken);
        } catch (InvalidJwtException | IOException | MalformedClaimException e)
        {
            throw new RuntimeException(e);
        }

        DefaultJwtAccessTokenIssuerProvider provider = _configuration.getJwtAccessTokenIssuerProvider();

        try {
            @Nullable AccessTokenIssuer issuer = provider.getDefaultJwtAccessTokenIssuer();
            if (issuer == null)
            {
                throw _configuration.getExceptionFactory()
                        .badRequestException(ErrorCode.TOKEN_ISSUANCE_ERROR, "JSON Web Tokens not enabled.");
            }

            //TODO: support multiple aud in token?
            String externalAudience = Objects.toString(result.claims().get("aud"), null);
//            if (externalAudience == null || !context.getClient().getAudiences().contains(externalAudience))
            if (externalAudience == null || !clientAud.contains(externalAudience))
            {
                throw _configuration.getExceptionFactory()
                        .badRequestException(ErrorCode.TOKEN_ISSUANCE_ERROR,
                                "The provided audience does not match the expected audience.");
            }

            String requestedScope = null;
            try
            {
                requestedScope = context.getRequest().getFormParameterValueOrError("scope");
            } catch (Exception ignore) {}

            ScopeDownscoper.Result ds = ScopeDownscoper.downscope(
                    result.scopes(),
                    context.getClient().getScopeNames(),
                    requestedScope
            );

            if (ds.isEmpty())
            {
                throw _configuration.getExceptionFactory()
                        .badRequestException(ErrorCode.TOKEN_ISSUANCE_ERROR,
                                "No allowed scopes after downscoping");
            }

            Set<String> intendedScopes = ds.effectiveScopes();
            Set<String> intendedAud = Set.of(externalAudience);

            OAuthTokenExchangeTokenProcedurePluginContext fullContext = context.getInitializedContext(
                    SubjectAttributes.of(result.subject()),
                    ContextAttributes.empty(),
                    intendedAud,
                    intendedScopes
            );

            var tokenData = fullContext.getDefaultAccessTokenData()
                    .with(Attribute.of("user_id", result.subject())); //adding a user_id claim


            var delegation = fullContext.getDefaultDelegationData();

            @Nullable String issuedAccessToken = issuer.issue(
                    AccessTokenAttributes.of(tokenData),
                    fullContext.issueDelegation(delegation)
            );

            if (issuedAccessToken == null)
            {
                throw _configuration.getExceptionFactory()
                        .badRequestException(ErrorCode.TOKEN_ISSUANCE_ERROR, "No access token issued.");
            }

            var responseData = new HashMap<String, Object>();
            responseData.put("scope", tokenData.get("scope").getValue());
            responseData.put("access_token", issuedAccessToken);
            responseData.put("token_type", "bearer");
            responseData.put("expires_in", Long.parseLong(tokenData.get("exp").getValue().toString()) - Instant.now().getEpochSecond());
            responseData.put("issued_token_type", "urn:ietf:params:oauth:token-type:access_token");

            return ResponseModel.mapResponseModel(responseData);

        }
        catch (TokenIssuerException e)
        {
            return ResponseModel.problemResponseModel("token_issuer_exception", "Could not issue new tokens");
        }
    }
}
