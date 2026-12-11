/*
 * Copyright (c) 2021-2025, WSO2 LLC. (http://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.oauth2.grant.token.exchange;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.apache.commons.collections.MapUtils;
import org.apache.commons.lang.ArrayUtils;
import org.apache.commons.lang.StringUtils;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.wso2.carbon.context.PrivilegedCarbonContext;
import org.wso2.carbon.identity.application.authentication.framework.exception.UserIdNotFoundException;
import org.wso2.carbon.identity.application.authentication.framework.model.AuthenticatedUser;
import org.wso2.carbon.identity.application.common.model.ClaimMapping;
import org.wso2.carbon.identity.application.common.model.IdentityProvider;
import org.wso2.carbon.identity.central.log.mgt.utils.LoggerUtils;
import org.wso2.carbon.identity.core.util.IdentityCoreConstants;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.event.IdentityEventException;
import org.wso2.carbon.identity.handler.event.account.lock.exception.AccountLockException;
import org.wso2.carbon.identity.oauth.common.OAuth2ErrorCodes;
import org.wso2.carbon.identity.oauth.config.OAuthServerConfiguration;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDO;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.config.exceptions.OAuth2OIDCConfigOrgUsageScopeMgtServerException;
import org.wso2.carbon.identity.oauth2.config.utils.OAuth2OIDCConfigOrgUsageScopeUtils;
import org.wso2.carbon.identity.oauth2.dto.OAuth2AccessTokenRespDTO;
import org.wso2.carbon.identity.oauth2.grant.token.exchange.Constants.TokenExchangeConstants;
import org.wso2.carbon.identity.oauth2.grant.token.exchange.internal.TokenExchangeServiceComponent;
import org.wso2.carbon.identity.oauth2.grant.token.exchange.utils.TokenExchangeUtils;
import org.wso2.carbon.identity.oauth2.model.RequestParameter;
import org.wso2.carbon.identity.oauth2.token.OAuthTokenReqMessageContext;
import org.wso2.carbon.identity.oauth2.token.handlers.grant.AbstractAuthorizationGrantHandler;
import org.wso2.carbon.identity.oauth2.util.ClaimsUtil;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;
import org.wso2.carbon.identity.organization.management.service.exception.OrganizationManagementException;
import org.wso2.carbon.identity.organization.management.service.util.OrganizationManagementUtil;
import org.wso2.carbon.idp.mgt.IdentityProviderManagementException;
import org.wso2.carbon.idp.mgt.IdentityProviderManager;
import org.wso2.carbon.user.api.UserStoreClientException;
import org.wso2.carbon.user.core.UserStoreException;
import org.wso2.carbon.user.core.common.AbstractUserStoreManager;
import org.wso2.carbon.user.core.listener.UserOperationEventListener;
import org.wso2.carbon.user.core.util.UserCoreUtil;
import org.wso2.carbon.utils.DiagnosticLog;
import org.wso2.carbon.utils.multitenancy.MultitenantConstants;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import static org.wso2.carbon.identity.oauth.common.OAuthConstants.ACT;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.ACTOR_SUBJECT;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.EXISTING_ACT_CLAIM;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.IMPERSONATED_SUBJECT;
import static org.wso2.carbon.identity.oauth.common.OAuthConstants.IMPERSONATING_ACTOR;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.Constants.TokenExchangeConstants.AZP;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.Constants.TokenExchangeConstants.MAY_ACT;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.Constants.TokenExchangeConstants.ORG_ID;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.Constants.TokenExchangeConstants.SUB;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.Constants.TokenExchangeConstants.SUBJECT_TOKEN;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.Constants.TokenExchangeConstants.SUBJECT_TOKEN_CLIENT_ID;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.Constants.TokenExchangeConstants.USER_ORG;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.utils.TokenExchangeUtils.checkExpirationTime;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.utils.TokenExchangeUtils.checkNotBeforeTime;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.utils.TokenExchangeUtils.getClaimSet;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.utils.TokenExchangeUtils.getIDP;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.utils.TokenExchangeUtils.getIDPAlias;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.utils.TokenExchangeUtils.getSignedJWT;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.utils.TokenExchangeUtils.handleClientException;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.utils.TokenExchangeUtils.handleCustomClaims;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.utils.TokenExchangeUtils.handleException;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.utils.TokenExchangeUtils.parseTokenExchangeConfiguration;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.utils.TokenExchangeUtils.setAuthorizedUserForImpersonation;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.utils.TokenExchangeUtils.validateIssuedAtTime;
import static org.wso2.carbon.identity.oauth2.grant.token.exchange.utils.TokenExchangeUtils.validateSignature;
import static org.wso2.carbon.identity.oauth2.util.OAuth2Util.isJWT;

/**
 * Class to handle Token Exchange grant type.
 */
public class TokenExchangeGrantHandler extends AbstractAuthorizationGrantHandler {

    private static final Log log = LogFactory.getLog(TokenExchangeGrantHandler.class);
    private int validityPeriodInMin;
    private String requestedTokenType = Constants.TokenExchangeConstants.JWT_TOKEN_TYPE;
    private String impersonator;

    /**
     * Initialize the TokenExchangeGrantHandler.
     *
     * @throws IdentityOAuth2Exception Error when initializing
     */
    public void init() throws IdentityOAuth2Exception {

        super.init();
        Map<String, String> configMap = parseTokenExchangeConfiguration();
        setValidityPeriod(configMap.get(Constants.ConfigElements.IAT_VALIDITY_PERIOD_IN_MIN));
        if (log.isDebugEnabled()) {
            log.debug("IAT validity period is set to: " + validityPeriodInMin + "minutes for "
                    + "Token Exchange grant");
        }
    }

    /**
     * Validate the Token Exchange Grant.
     * Checks whether the token request satisfies the requirements to exchange the token.
     *
     * @param tokReqMsgCtx OAuthTokenReqMessageContext
     * @return true or false if the grant_type is valid or not.
     * @throws IdentityOAuth2Exception Error when validating the Token Exchange Grant
     */
    @Override
    public boolean validateGrant(OAuthTokenReqMessageContext tokReqMsgCtx) throws IdentityOAuth2Exception {

        String requestedAudience = null;
        RequestParameter[] params = tokReqMsgCtx.getOauth2AccessTokenReqDTO().getRequestParameters();
        Map<String, String> requestParams = Arrays.stream(params).collect(Collectors.toMap(RequestParameter::getKey,
                requestParam -> requestParam.getValue()[0]));
        String subjectTokenType = requestParams.get(Constants.TokenExchangeConstants.SUBJECT_TOKEN_TYPE);

        if (requestParams.get(Constants.TokenExchangeConstants.REQUESTED_TOKEN_TYPE) != null) {
            requestedTokenType = requestParams.get(Constants.TokenExchangeConstants.REQUESTED_TOKEN_TYPE);
        }
        if (requestParams.get(Constants.TokenExchangeConstants.AUDIENCE) != null) {
            requestedAudience = requestParams.get(Constants.TokenExchangeConstants.AUDIENCE);
        }

        String tenantDomain = getTenantDomain(tokReqMsgCtx);
        SignedJWT subjectSignedJWT = null;
        JWTClaimsSet subjectClaimsSet = null;

        if (hasSubjectAndActorTokenParameters(requestParams)) {
            subjectSignedJWT = getSignedJWT(requestParams.get(SUBJECT_TOKEN));
            if (subjectSignedJWT == null) {
                handleException(OAuth2ErrorCodes.INVALID_REQUEST,
                        "No Valid subject token was found for " + TokenExchangeConstants.TOKEN_EXCHANGE_GRANT_TYPE);
            }
            subjectClaimsSet = getClaimSet(subjectSignedJWT);
            if (subjectClaimsSet == null) {
                handleException(OAuth2ErrorCodes.INVALID_REQUEST, "Claim values are empty in the given Subject Token");
            }

            if (isImpersonationRequest(subjectClaimsSet)) {
                // Impersonation: subject token has may_act, actor token is present and pre-authorized.
                validateSubjectToken(tokReqMsgCtx, tenantDomain, subjectSignedJWT, subjectClaimsSet);
                validateActorToken(tokReqMsgCtx, requestParams, tenantDomain);
                tokReqMsgCtx.setImpersonationRequest(true);
                setSubjectAsAuthorizedUser(tokReqMsgCtx, requestParams, tenantDomain);
                return true;
            }
        }

        validateRequestedTokenType(requestedTokenType);

        if (Constants.TokenExchangeConstants.JWT_TOKEN_TYPE.equals(subjectTokenType) || (Constants
                .TokenExchangeConstants.ACCESS_TOKEN_TYPE.equals(subjectTokenType)) && isJWT(requestParams
                .get(SUBJECT_TOKEN))) {
            if (subjectClaimsSet == null) {
                subjectSignedJWT = getSignedJWT(requestParams.get(SUBJECT_TOKEN));
                if (subjectSignedJWT == null) {
                    handleException(OAuth2ErrorCodes.INVALID_REQUEST, "No Valid subject token was found for "
                            + TokenExchangeConstants.TOKEN_EXCHANGE_GRANT_TYPE);
                }
                subjectClaimsSet = getClaimSet(subjectSignedJWT);
                if (subjectClaimsSet == null) {
                    handleException(OAuth2ErrorCodes.INVALID_REQUEST,
                            "Claim values are empty in the given JSON Web Token");
                }
            }

            boolean delegationRequest = isDelegationRequest(requestParams, subjectClaimsSet);
            if (delegationRequest) {
                // Delegation: subject token has act claim or new actor token is present.
                tokReqMsgCtx.setDelegationRequest(true);
            }

            handleJWTSubjectToken(tokReqMsgCtx, tenantDomain, requestedAudience, subjectSignedJWT, subjectClaimsSet);
            if (tokReqMsgCtx.getAuthorizedUser() != null && !tokReqMsgCtx.getAuthorizedUser().isFederatedUser()) {
                validateLocalUser(tokReqMsgCtx, requestParams);
            }

            if (delegationRequest) {
                // Preserve any existing act claim from a previous delegation as the base of the chain.
                Map<String, Object> existingActClaim = extractActClaim(subjectClaimsSet);
                if (existingActClaim != null) {
                    tokReqMsgCtx.addProperty(EXISTING_ACT_CLAIM, existingActClaim);
                    if (log.isDebugEnabled()) {
                        log.debug("Found an existing act claim chain.");
                    }
                }

                // A new actor token, when present, adds the next level to the delegation chain.
                if (requestParams.containsKey(TokenExchangeConstants.ACTOR_TOKEN)) {
                    validateActorTokenForDelegation(tokReqMsgCtx, requestParams, tenantDomain, existingActClaim);
                }
            }
        } else {
            handleException(OAuth2ErrorCodes.INVALID_REQUEST,
                    "Unsupported subject token type : " + subjectTokenType + " provided");
        }
        return true;
    }


    /**
     * Checks whether the request carries the subject and actor token parameters required for an
     * impersonation or delegation token exchange.
     *
     * @param requestParams request parameter map.
     * @return true if all four subject/actor token parameters are present.
     */
    private boolean hasSubjectAndActorTokenParameters(Map<String, String> requestParams) {

        return requestParams.containsKey(SUBJECT_TOKEN)
                && requestParams.containsKey(TokenExchangeConstants.SUBJECT_TOKEN_TYPE)
                && requestParams.containsKey(TokenExchangeConstants.ACTOR_TOKEN)
                && requestParams.containsKey(TokenExchangeConstants.ACTOR_TOKEN_TYPE);
    }

    /**
     * Checks if the token request is an impersonation request.
     *
     * @param subjectClaimsSet claims from the subject token.
     * @return true if the subject token carries a may_act claim, false otherwise.
     */
    private boolean isImpersonationRequest(JWTClaimsSet subjectClaimsSet) {

        // Impersonation requires a may_act claim in the subject token.
        return subjectClaimsSet.getClaim(MAY_ACT) != null;
    }

    /**
     * Checks if the token request is a delegation request.
     * Delegation occurs when the subject token has no may_act claim and either:
     * <ul>
     *   <li>The subject token already carries an act claim from a previous delegation, OR</li>
     *   <li>A new actor token is presented.</li>
     * </ul>
     *
     * @param requestParams    request parameter map.
     * @param subjectClaimsSet claims from the subject token.
     * @return true if the request is a delegation request, false otherwise.
     */
    private boolean isDelegationRequest(Map<String, String> requestParams, JWTClaimsSet subjectClaimsSet) {

        // Subject token must not carry a may_act claim.
        if (subjectClaimsSet.getClaim(MAY_ACT) != null) {
            return false;
        }
        // The subject token already carries an act claim from a previous delegation.
        if (subjectClaimsSet.getClaim(ACT) != null) {
            return true;
        }
        // Otherwise, delegation requires a new actor token to be presented.
        return requestParams.containsKey(TokenExchangeConstants.ACTOR_TOKEN) &&
                requestParams.containsKey(TokenExchangeConstants.ACTOR_TOKEN_TYPE);
    }

    /**
     * Safely extracts and validates the act claim from a JWT claims set.
     *
     * @param claimsSet The JWT claims set
     * @return The act claim as a Map, or null if no act claim is present
     * @throws IdentityOAuth2Exception if the act claim is present but malformed
     */
    private Map<String, Object> extractActClaim(JWTClaimsSet claimsSet) throws IdentityOAuth2Exception {

        Object rawActClaim = claimsSet.getClaim(ACT);

        // No act claim = valid (no delegation)
        if (rawActClaim == null) {
            return null;
        }

        // Act exists but wrong type = INVALID TOKEN
        if (!(rawActClaim instanceof Map)) {
            handleException(OAuth2ErrorCodes.INVALID_REQUEST,
                    "Invalid act claim: expected JSON object, got " + rawActClaim.getClass().getName());
        }

        Map<String, Object> actClaim = (Map<String, Object>) rawActClaim;

        // Act exists but missing or blank required 'sub' = INVALID TOKEN
        if (actClaim.get(SUB) == null || StringUtils.isBlank(actClaim.get(SUB).toString())) {
            handleException(OAuth2ErrorCodes.INVALID_REQUEST,
                    "Invalid act claim: missing required 'sub' field");
        }

        return actClaim;
    }

    /**
     * Validates the subject token provided in the token exchange request.
     * Checks if the subject token is signed by the Authorization Server (AS),
     * validates the token claims, and ensures it's intended for the correct audience and issuer.
     *
     * @param tokReqMsgCtx OauthTokenReqMessageContext
     * @param tenantDomain The tenant domain associated with the request.
     * @param signedJWT    The parsed subject token.
     * @param claimsSet    The claims extracted from the subject token.
     * @throws IdentityOAuth2Exception If there's an error during token validation.
     */
    private void validateSubjectToken(OAuthTokenReqMessageContext tokReqMsgCtx, String tenantDomain,
                                      SignedJWT signedJWT, JWTClaimsSet claimsSet)
            throws IdentityOAuth2Exception {

        // Validate mandatory claims
        String subject = resolveSubject(claimsSet);
        validateMandatoryClaims(claimsSet, subject);

        impersonator = resolveImpersonator(claimsSet);
        if (StringUtils.isBlank(impersonator)) {
            // If claim values are empty, handle the exception
            handleException(OAuth2ErrorCodes.INVALID_REQUEST, "Impersonator is not found in subject token.");
        }
        String jwtIssuer = claimsSet.getIssuer();
        IdentityProvider identityProvider = getIdentityProvider(tokReqMsgCtx, jwtIssuer, tenantDomain);

        try {
            if (validateSignature(signedJWT, identityProvider, tenantDomain)) {
                log.debug("Signature/MAC validated successfully for subject token.");
            } else {
                handleException(OAuth2ErrorCodes.INVALID_REQUEST, "Signature or Message Authentication "
                        + "invalid for subject token.");
            }
        } catch (JOSEException e) {
            handleException(OAuth2ErrorCodes.INVALID_REQUEST, "Error when verifying signature for subject token ", e);
        }

        checkJWTValidity(claimsSet);

        // Validate the audience of the subject token
        List<String> audiences = claimsSet.getAudience();
        if (!validateSubjectTokenAudience(audiences, tokReqMsgCtx)) {
            TokenExchangeUtils.handleClientException(TokenExchangeConstants.INVALID_TARGET,
                    "Invalid audience values provided for subject token.");
        }

        // Validate the issuer of the subject token
        validateTokenIssuer(jwtIssuer, tenantDomain);

        tokReqMsgCtx.addProperty(IMPERSONATED_SUBJECT, subject);
        tokReqMsgCtx.setScope(getScopes(claimsSet, tokReqMsgCtx));
    }

    /**
     * Retrieves the scopes claim from the JWTClaimsSet object and splits it into an array of individual scope strings.
     * Assumes that the scopes claim is represented as a space-delimited string.
     *
     * @param claimsSet    The JWTClaimsSet object containing the token claims.
     * @param tokReqMsgCtx
     * @return An array of individual scope strings extracted from the scopes claim.
     */
    private String[] getScopes(JWTClaimsSet claimsSet, OAuthTokenReqMessageContext tokReqMsgCtx) {

        String[] requestedScopes = tokReqMsgCtx.getOauth2AccessTokenReqDTO().getScope();
        String[] approvedScopes = Optional.ofNullable(claimsSet.getClaims().get(TokenExchangeConstants.SCOPE))
                .map(Object::toString)
                .map(scope -> scope.split("\\s+"))
                .orElse(new String[0]);
        if (ArrayUtils.isEmpty(requestedScopes)) {
            return approvedScopes;
        }
        return filterRequestedScopes(requestedScopes, approvedScopes);
    }

    private String[] filterRequestedScopes(String[] requestedScopes, String[] approvedScopes) {

        Set<String> approvedScopesSet = new HashSet<>(Arrays.asList(approvedScopes));
        Set<String> commonScopes = new HashSet<>();
        for (String scope : requestedScopes) {
            if (approvedScopesSet.contains(scope)) {
                commonScopes.add(scope);
            }
        }

        return commonScopes.toArray(new String[0]);
    }

    /**
     * Resolves the scopes for the issued token and sets them on the request context. For local IdP subject
     * tokens, limits the scopes to the intersection of the requested and subject token scopes on delegation requests
     * or when the "LimitScopesToSubjectToken" configuration is enabled. For federated subject tokens, no scopes are
     * issued when the "tokenExchangeRestrictScopeIssuanceForFederatedTokens" configuration is enabled on the
     * application.
     *
     * @param tokReqMsgCtx            Token request message context.
     * @param claimsSet               Subject token claims.
     * @param isLocalIdentityProvider Whether the subject token was issued by the local (resident) IdP.
     * @param tenantDomain            The tenant domain associated with the request.
     */
    private void handleRequestedScopes(OAuthTokenReqMessageContext tokReqMsgCtx, JWTClaimsSet claimsSet,
                                       boolean isLocalIdentityProvider, String tenantDomain) {

        String[] requestedScopes = tokReqMsgCtx.getOauth2AccessTokenReqDTO().getScope();

        if (!isLocalIdentityProvider) {
            if (TokenExchangeUtils.isRestrictScopeIssuanceForFederatedTokensEnabled(tokReqMsgCtx)) {
                tokReqMsgCtx.setScope(new String[0]);
            } else {
                tokReqMsgCtx.setScope(requestedScopes);
            }
            return;
        }

        RequestParameter[] params = tokReqMsgCtx.getOauth2AccessTokenReqDTO().getRequestParameters();
        Map<String, String> requestParams = Arrays.stream(params).collect(Collectors.toMap(RequestParameter::getKey,
                requestParam -> requestParam.getValue()[0]));
        boolean enableScopeLimiting = hasSubjectAndActorTokenParameters(requestParams)
                || TokenExchangeUtils.isLimitScopesToSubjectTokenEnabled(tenantDomain);

        if (enableScopeLimiting && ArrayUtils.isNotEmpty(requestedScopes)) {
            tokReqMsgCtx.setScope(getScopes(claimsSet, tokReqMsgCtx));
        } else {
            tokReqMsgCtx.setScope(requestedScopes);
        }
    }

    private String resolveImpersonator(JWTClaimsSet claimsSet) {

        if (claimsSet.getClaim(MAY_ACT) != null) {

            Map<String, String>  mayActClaimSet = (Map) claimsSet.getClaim(MAY_ACT);
            return mayActClaimSet.get(SUB);
        }
        return null;
    }

    /**
     * Validates the subject token provided in the token exchange request.
     * Checks if the subject token is signed by the Authorization Server (AS),
     * validates the token claims, and ensures it's intended for the correct audience and issuer.
     *
     * @param tokReqMsgCtx  OauthTokenReqMessageContext
     * @param requestParams A Map<String, String> containing the request parameters.
     * @param tenantDomain  The tenant domain associated with the request.
     * @throws IdentityOAuth2Exception If there's an error during token validation.
     */
    private void validateActorToken(OAuthTokenReqMessageContext tokReqMsgCtx, Map<String, String> requestParams,
                                    String tenantDomain)
            throws IdentityOAuth2Exception {

        // Retrieve the signed JWT object from the request parameters
        SignedJWT signedJWT = getSignedJWT(requestParams.get(TokenExchangeConstants.ACTOR_TOKEN));
        if (signedJWT == null) {
            // If no valid subject token found, handle the exception
            handleException(OAuth2ErrorCodes.INVALID_REQUEST, "No Valid subject token was found for "
                            + TokenExchangeConstants.TOKEN_EXCHANGE_GRANT_TYPE);
        }

        // Extract claims from the JWT
        JWTClaimsSet claimsSet = getClaimSet(signedJWT);
        if (claimsSet == null) {
            // If claim values are empty, handle the exception
            handleException(OAuth2ErrorCodes.INVALID_REQUEST, "Claim values are empty in the given Actor Token");
        }

        // Validate mandatory claims
        String actorTokenSubject = resolveSubject(claimsSet);
        validateMandatoryClaims(claimsSet, actorTokenSubject);
        if (!StringUtils.equals(impersonator, actorTokenSubject)) {
            // If claim values are empty, handle the exception
            handleException(OAuth2ErrorCodes.INVALID_REQUEST, "Subject of actor token and subject are different.");
        }
        String jwtIssuer = claimsSet.getIssuer();
        IdentityProvider identityProvider = getIdentityProvider(tokReqMsgCtx, jwtIssuer, tenantDomain);

        try {
            if (validateSignature(signedJWT, identityProvider, tenantDomain)) {
                log.debug("Signature/MAC validated successfully for actor token.");
            } else {
                handleException(OAuth2ErrorCodes.INVALID_REQUEST, "Signature or Message Authentication "
                        + "invalid for actor token.");
            }
        } catch (JOSEException e) {
            handleException(OAuth2ErrorCodes.INVALID_REQUEST, "Error when verifying signature for actor token ", e);
        }

        // Check the validity of the JWT
        checkJWTValidity(claimsSet);

        // Validate the issuer of the subject token
        validateTokenIssuer(jwtIssuer, tenantDomain);

        tokReqMsgCtx.addProperty(IMPERSONATING_ACTOR, actorTokenSubject);
    }

    /**
     * Validates the actor token for delegation requests.
     * Unlike impersonation, delegation does NOT require validating that the actor
     * token subject
     * matches an impersonator from the may_act claim, since delegation doesn't use
     * may_act.
     *
     * @param tokReqMsgCtx    OauthTokenReqMessageContext
     * @param requestParams   A Map<String, String> containing the request parameters.
     * @param tenantDomain    The tenant domain associated with the request.
     * @param existingActClaim The act claim already present on the subject token (the current
     *                         delegation chain), or {@code null} if there is none.
     * @throws IdentityOAuth2Exception If there's an error during token validation.
     */
    private void validateActorTokenForDelegation(OAuthTokenReqMessageContext tokReqMsgCtx,
                                                 Map<String, String> requestParams,
                                                 String tenantDomain,
                                                 Map<String, Object> existingActClaim)
            throws IdentityOAuth2Exception {

        String actorTokenType = requestParams.get(TokenExchangeConstants.ACTOR_TOKEN_TYPE);
        if (!(TokenExchangeConstants.JWT_TOKEN_TYPE.equals(actorTokenType) || (TokenExchangeConstants
                .ACCESS_TOKEN_TYPE.equals(actorTokenType)) && isJWT(requestParams
                .get(TokenExchangeConstants.ACTOR_TOKEN)))) {
            handleException(OAuth2ErrorCodes.INVALID_REQUEST,
                    "Unsupported actor token type : " + actorTokenType + " provided");
        }

        // Retrieve the signed JWT object from the request parameters
        SignedJWT signedJWT = getSignedJWT(requestParams.get(TokenExchangeConstants.ACTOR_TOKEN));
        if (signedJWT == null) {
            // If no valid actor token found, handle the exception
            handleException(OAuth2ErrorCodes.INVALID_REQUEST, "No Valid actor token was found for "
                    + TokenExchangeConstants.TOKEN_EXCHANGE_GRANT_TYPE);
        }

        // Extract claims from the JWT
        JWTClaimsSet claimsSet = getClaimSet(signedJWT);
        if (claimsSet == null) {
            // If claim values are empty, handle the exception
            handleException(OAuth2ErrorCodes.INVALID_REQUEST, "Claim values are empty in the given Actor Token");
        }

        // Validate mandatory claims
        String actorTokenSubject = resolveSubject(claimsSet);
        validateMandatoryClaims(claimsSet, actorTokenSubject);

        String jwtIssuer = claimsSet.getIssuer();
        IdentityProvider identityProvider = getIdentityProvider(tokReqMsgCtx, jwtIssuer, tenantDomain);

        boolean isOrganizationLocalToken = Constants.LOCAL_IDP_NAME.equals(identityProvider.getIdentityProviderName())
                && isOrganization(tenantDomain);
        String issuerTenantDomain = tenantDomain;
        if (isOrganizationLocalToken) {
            /*
             An actor token of a sub organization application is issued and signed by the organization configured as
             the token issuer of the application. Resolve that organization, validating the issuer of the token against
             it, as for the subject token.
            */
            issuerTenantDomain = TokenExchangeUtils.resolveIssuerTenantDomain(jwtIssuer,
                    resolveActorClientId(claimsSet), tenantDomain);
        }

        try {
            if (validateSignature(signedJWT, identityProvider, issuerTenantDomain)) {
                log.debug("Signature/MAC validated successfully for actor token.");
            } else {
                handleException(OAuth2ErrorCodes.INVALID_REQUEST, "Signature or Message Authentication "
                        + "invalid for actor token.");
            }
        } catch (JOSEException e) {
            handleException(OAuth2ErrorCodes.INVALID_REQUEST, "Error when verifying signature for actor token ", e);
        }

        // Check the validity of the JWT
        checkJWTValidity(claimsSet);

        /*
         Validate the issuer of the actor token. The issuer of a sub organization token was validated against the
         token issuer of its application when resolving the issuer organization.
        */
        if (!isOrganizationLocalToken) {
            validateTokenIssuer(jwtIssuer, tenantDomain);
        }

        // Verify the actor subject resolves to a registered, active user.
        validateActorSubject(tokReqMsgCtx, actorTokenSubject, claimsSet);

        // Determine the current top of the delegation chain (the most recent actor).
        String existingActorSubject = null;
        if (existingActClaim != null && existingActClaim.get(SUB) != null) {
            existingActorSubject = existingActClaim.get(SUB).toString();
        }

        // Only add a new delegation level when the actor differs from the current top of the chain.
        if (!StringUtils.equals(actorTokenSubject, existingActorSubject)) {
            tokReqMsgCtx.addProperty(ACTOR_SUBJECT, actorTokenSubject);
            if (log.isDebugEnabled()) {
                log.debug("Adding a new delegation level for the actor token subject.");
            }
        } else if (log.isDebugEnabled()) {
            log.debug("Actor token subject matches the current top of the delegation chain; "
                    + "carrying the existing act claim forward unchanged.");
        }
    }

    private void validateTokenIssuer(String jwtIssuer, String tenantDomain) throws IdentityOAuth2Exception {

        String expectedIssuer = OAuth2Util.getIdTokenIssuer(tenantDomain);
        // Tokens issued before FAPI 2.0 was enabled for the tenant carry the resident IdP entity ID.
        if (!StringUtils.equals(expectedIssuer, jwtIssuer)
                && !StringUtils.equals(OAuth2Util.getResidentIdpEntityId(tenantDomain), jwtIssuer)) {
            handleException(TokenExchangeConstants.INVALID_TARGET, "Invalid issuer values provided");
        }
    }

    private boolean validateSubjectTokenAudience(List<String> audiences,
                                                 OAuthTokenReqMessageContext tokenReqMessageContext) {

        String expectedAudience = tokenReqMessageContext.getOauth2AccessTokenReqDTO().getClientId();
        return audiences.contains(expectedAudience);
    }

    /**
     * Sets the authorized user for an OAuth token request context based on a subject token.
     * This method extracts a signed JWT from the provided request parameters, validates it,
     * and resolves the subject (user) contained within the JWT. It then sets the resolved subject
     * as the authorized user in the OAuth token request context, specifically for impersonation scenarios.
     *
     * @param tokReqMsgCtx   The OAuth token request message context.
     * @param requestParams  The map containing request parameters, including the subject token.
     * @param tenantDomain   The tenant domain within which the identity provider and user reside.
     * @throws IdentityOAuth2Exception if an error occurs while processing the subject token,
     *                                  resolving the identity provider, or setting the authorized user.
     */
    private void setSubjectAsAuthorizedUser(OAuthTokenReqMessageContext tokReqMsgCtx,
                                            Map<String, String> requestParams,
                                            String tenantDomain) throws IdentityOAuth2Exception {

        SignedJWT signedJWT = getSignedJWT(requestParams.get(SUBJECT_TOKEN));

        JWTClaimsSet claimsSet = getClaimSet(signedJWT);
        String jwtIssuer = claimsSet.getIssuer();
        String subject = resolveSubject(claimsSet);
        String authorizedOrgId = resolveUserAccessingOrgId(claimsSet);
        String userResideOrgId = resolveUserResideOrgId(claimsSet);
        IdentityProvider identityProvider = getIdentityProvider(tokReqMsgCtx, jwtIssuer, tenantDomain);
        if (authorizedOrgId != null && userResideOrgId != null) {
            setAuthorizedUserForImpersonation(
                    tokReqMsgCtx, identityProvider, subject, claimsSet, tenantDomain, authorizedOrgId, userResideOrgId);
        } else {
            setAuthorizedUserForImpersonation(
                    tokReqMsgCtx, identityProvider, subject, claimsSet, tenantDomain);
        }

        if (log.isDebugEnabled()) {
            log.debug("Subject(sub) found in JWT: " + subject + " and set as the Authorized User.");
        }
    }

    private void validateLocalUser(OAuthTokenReqMessageContext tokReqMsgCtx, Map<String, String> requestParams)
            throws IdentityOAuth2Exception {

        String userId = null;
        try {
            userId = tokReqMsgCtx.getAuthorizedUser().getUserId();
        } catch (UserIdNotFoundException e) {
            handleException(OAuth2ErrorCodes.SERVER_ERROR, e);
        }

        AbstractUserStoreManager userStoreManager = TokenExchangeUtils.getUserStoreManager(tokReqMsgCtx);
        String userName;
        try {
            userName = userStoreManager.getUserNameFromUserID(userId);
        } catch (UserStoreException e) {
            handleException(OAuth2ErrorCodes.SERVER_ERROR, e);
            return;
        }

        for (UserOperationEventListener listener : TokenExchangeServiceComponent.getUserOperationEventListeners()) {
            try {
                IdentityUtil.threadLocalProperties.get().put(IdentityCoreConstants.SKIP_LOCAL_USER_CLAIM_UPDATE, true);
                listener.doPostAuthenticate(userName, false, userStoreManager);
            } catch (UserStoreException e) {
                if (e.getCause() instanceof AccountLockException) {
                    String errorMessage = "Local user authorization failed: linked local account with id " + userId +
                            " is locked";

                    if (LoggerUtils.isDiagnosticLogsEnabled()) {
                        triggerAccountLinkFailedDiagnosticLog(errorMessage);
                    }

                    handleException(OAuth2ErrorCodes.ACCESS_DENIED, errorMessage);
                }

                if (e.getCause() instanceof IdentityEventException) {
                    String errorMessage = "Local user authorization failed for user: " + userId +
                            " cause: " + e.getCause().getLocalizedMessage();

                    if (LoggerUtils.isDiagnosticLogsEnabled()) {
                        triggerAccountLinkFailedDiagnosticLog(errorMessage);
                    }

                    handleException(OAuth2ErrorCodes.ACCESS_DENIED, errorMessage);
                }

                if (e.getCause() instanceof UserStoreClientException) {
                    String errorMessage = "Error while validating linked local user: " +
                            e.getLocalizedMessage();

                    if (LoggerUtils.isDiagnosticLogsEnabled()) {
                        triggerAccountLinkFailedDiagnosticLog(errorMessage);
                    }

                    handleException(OAuth2ErrorCodes.ACCESS_DENIED, errorMessage);
                }

                handleException(OAuth2ErrorCodes.SERVER_ERROR, e);
            } finally {
                IdentityUtil.threadLocalProperties.get().remove(IdentityCoreConstants.SKIP_LOCAL_USER_CLAIM_UPDATE);
            }
        }
    }

    /**
     * Validate that the actor token subject resolves to a registered, active user.
     *
     * @param tokReqMsgCtx  OAuth token request message context.
     * @param actorSubject  Subject (sub) of the actor token.
     * @param actorClaimsSet  Claim set of the actor token.
     * @throws IdentityOAuth2Exception  Identity OAuth2 Exception.
     */
    private void validateActorSubject(OAuthTokenReqMessageContext tokReqMsgCtx, String actorSubject,
                                      JWTClaimsSet actorClaimsSet) throws IdentityOAuth2Exception {

        if (StringUtils.isBlank(actorSubject)) {
            handleException(OAuth2ErrorCodes.INVALID_REQUEST,
                    "Mandatory field - Subject is empty in the given Actor Token");
        }

        // Resolve the client id from the actor token
        String clientId = resolveActorClientId(actorClaimsSet);

        String tenantDomain = tokReqMsgCtx.getOauth2AccessTokenReqDTO().getTenantDomain();
        String userName;
        String userStoreDomain;
        try {
            // Resolve the actor from the store using the application's subject claim.
            AuthenticatedUser actor =
                    OAuth2Util.getAuthenticatedUserFromSubjectIdentifier(actorSubject, tenantDomain, clientId);
            userName = actor.getUserName();
            userStoreDomain = actor.getUserStoreDomain();
        } catch (IdentityOAuth2Exception e) {
            /*
             The subject could not be resolved by the application's subject claim.
             Fall back to resolving it as a user id.
             */
            if (log.isDebugEnabled()) {
                log.debug("Could not resolve the actor by the application's subject claim; retrying by treating "
                        + "the subject as a user id.", e);
            }
            AbstractUserStoreManager userStoreManager = TokenExchangeUtils.getUserStoreManager(tokReqMsgCtx);
            String domainQualifiedUserName;
            try {
                domainQualifiedUserName = userStoreManager.getUserNameFromUserID(actorSubject);
            } catch (UserStoreException ex) {
                handleException(OAuth2ErrorCodes.SERVER_ERROR, ex);
                return;
            }
            if (StringUtils.isBlank(domainQualifiedUserName)) {
                handleException(OAuth2ErrorCodes.INVALID_REQUEST,
                        "Actor token could not be resolved to a registered user.");
                return;
            }
            userStoreDomain = UserCoreUtil.extractDomainFromName(domainQualifiedUserName);
            userName = UserCoreUtil.removeDomainFromName(domainQualifiedUserName);
        }

        // Validate that the actor account is active, neither locked nor disabled.
        if (TokenExchangeUtils.isUserAccountLocked(userName, tenantDomain, userStoreDomain)
                || TokenExchangeUtils.isUserAccountDisabled(userName, tenantDomain, userStoreDomain)) {
            handleException(OAuth2ErrorCodes.ACCESS_DENIED,
                    "Actor account is inactive.");
        }
    }

    /**
     * Constrains the token audience to the requested {@code audience} parameter. Ignored for impersonation
     * requests. Throws if more than one audience is requested, or the requested audience is not a registered
     * audience of the application.
     *
     * @param tokReqMsgCtx Token request message context.
     * @param consumerKey  Consumer key of the application.
     * @param oAuthAppBean Application information.
     * @return the resolved audience list.
     * @throws IdentityOAuth2Exception if the requested audience is invalid, or an error occurred while
     *                                 resolving the audiences.
     */
    @Override
    protected List<String> resolveAudiences(OAuthTokenReqMessageContext tokReqMsgCtx, String consumerKey,
                                            OAuthAppDO oAuthAppBean) throws IdentityOAuth2Exception {

        List<String> allowedAudiences = OAuth2Util.getOIDCAudience(consumerKey, oAuthAppBean);

        if (tokReqMsgCtx.isImpersonationRequest()) {
            return allowedAudiences;
        }
        String requestedAudience = getRequestedAudience(tokReqMsgCtx);
        if (requestedAudience == null) {
            return allowedAudiences;
        }

        String[] audienceValues = requestedAudience.trim().split("\\s+");
        if (audienceValues.length > 1) {
            handleClientException(TokenExchangeConstants.INVALID_TARGET,
                    "Multiple audience values provided in the request");
        }
        if (!allowedAudiences.contains(audienceValues[0])) {
            handleClientException(TokenExchangeConstants.INVALID_TARGET,
                    "Invalid audience value provided : " + audienceValues[0]);
        }
        if (log.isDebugEnabled()) {
            log.debug("Limiting token audience to the requested audience: " + audienceValues[0]);
        }
        return Collections.singletonList(audienceValues[0]);
    }

    /**
     * Reads the {@code audience} parameter from the token exchange request, if present.
     *
     * @param tokReqMsgCtx Token request message context.
     * @return the raw requested audience value, or {@code null} if not present.
     */
    private String getRequestedAudience(OAuthTokenReqMessageContext tokReqMsgCtx) {

        RequestParameter[] params = tokReqMsgCtx.getOauth2AccessTokenReqDTO().getRequestParameters();
        if (params == null) {
            return null;
        }
        for (RequestParameter param : params) {
            if (TokenExchangeConstants.AUDIENCE.equals(param.getKey())) {
                String[] values = param.getValue();
                return (values != null && values.length > 0) ? values[0] : null;
            }
        }
        return null;
    }

    /**
     * Issue the Access token.
     *
     * @return <Code>OAuth2AccessTokenRespDTO</Code> representing the Access Token
     * @throws IdentityOAuth2Exception Error when generating or persisting the access token
     */
    @Override
    public OAuth2AccessTokenRespDTO issue(OAuthTokenReqMessageContext tokReqMsgCtx) throws IdentityOAuth2Exception {

        AuthenticatedUser user = tokReqMsgCtx.getAuthorizedUser();
        String appResidentOrganizationId = PrivilegedCarbonContext.getThreadLocalCarbonContext().
                getApplicationResidentOrganizationId();
        if (!tokReqMsgCtx.isImpersonationRequest() && user != null &&
                StringUtils.isNotBlank(appResidentOrganizationId)) {
            if (StringUtils.isBlank(user.getAccessingOrganization())) {
                user.setAccessingOrganization(appResidentOrganizationId);
            }
            if (StringUtils.isBlank(user.getUserResidentOrganization())) {
                user.setUserResidentOrganization(appResidentOrganizationId);
            }
        }
        OAuth2AccessTokenRespDTO tokenRespDTO = super.issue(tokReqMsgCtx);
        return completeTokenResponse(tokenRespDTO, tokReqMsgCtx, user);
    }

    /**
     * Cache the user attributes against the issued token and add the issued token type to the response.
     * An error response, where no token was issued (e.g. the pre issue access token action failed the request),
     * is returned as it is.
     *
     * @param tokenRespDTO Token response from the default grant handler flow.
     * @param tokReqMsgCtx Token request message context.
     * @param user         Authorized user of the request.
     * @return Token response.
     */
    OAuth2AccessTokenRespDTO completeTokenResponse(OAuth2AccessTokenRespDTO tokenRespDTO,
                                                   OAuthTokenReqMessageContext tokReqMsgCtx, AuthenticatedUser user) {

        if (tokenRespDTO.isError()) {
            return tokenRespDTO;
        }
        Map<ClaimMapping, String> userAttributes = user.getUserAttributes();
        if (MapUtils.isNotEmpty(userAttributes)) {
            ClaimsUtil.addUserAttributesToCache(tokenRespDTO, tokReqMsgCtx, userAttributes);
        }
        tokenRespDTO.addParameter(Constants.TokenExchangeConstants.ISSUED_TOKEN_TYPE, requestedTokenType);
        return tokenRespDTO;
    }

    /**
     * Returns if token exchange grant type could issue refresh tokens.
     *
     * @return true | false if token exchange grant type can issue refresh tokens or not.
     * @throws IdentityOAuth2Exception Error when checking if this grant type can issue refresh tokens or not
     */
    @Override
    public boolean issueRefreshToken() throws IdentityOAuth2Exception {

        return OAuthServerConfiguration.getInstance().getValueForIsRefreshTokenAllowed(Constants.TokenExchangeConstants
                .TOKEN_EXCHANGE_GRANT_TYPE);
    }

    /**
     * Method to validate the custom claims.
     * In order to write your own way of validation, you can extend this class and override this method.
     *
     * @param customClaims a map of custom claims
     * @param idp          - Identity Provider
     * @param params       - Parameters sent in request
     * @return whether the token is valid based on other claim values
     */
    protected boolean validateCustomClaims(Map<String, Object> customClaims, IdentityProvider idp,
                                           RequestParameter[] params) {

        return true;
    }

    /**
     * Method to enrich the custom claims.
     * In order to enrich custom claims to JWT, you can extend this class and override this method.
     *
     * @param customClaims a map of custom claims
     * @param idp          - Identity Provider
     * @param params       - Parameters sent in request
     */
    protected void enrichCustomClaims(Map<String, Object> customClaims, IdentityProvider idp,
                                      RequestParameter[] params) {

    }

    /**
     * @deprecated Use {@link #validateAudience(List, IdentityProvider, String, RequestParameter[], String)} instead.
     * Method to validate the audience value sent in the request.
     * You can extend this class and override this method to add your validation logic.
     *
     * @param audiences         - Audiences claims in JWT Type Token
     * @param idp               - Identity Provider
     * @param requestedAudience - Audience value sent in the payload
     * @param params            - Parameters sent in request
     * @return whether the audience is valid or not
     */
    @Deprecated
    protected boolean validateAudience(List<String> audiences, IdentityProvider idp, String requestedAudience,
                                       RequestParameter[] params) {

        return audiences != null && audiences.stream().anyMatch(aud -> aud.equals(idp.getAlias()));
    }

    /**
     * Method to validate the audience value sent in the request.
     * You can extend this class and override this method to add your validation logic.
     *
     * @param audiences         - Audiences claims in JWT Type Token
     * @param idp               - Identity Provider
     * @param requestedAudience - Audience value sent in the payload
     * @param params            - Parameters sent in request
     * @return whether the audience is valid or not
     */
    protected boolean validateAudience(List<String> audiences, IdentityProvider idp, String requestedAudience,
                                       RequestParameter[] params, String tenantDomain) throws IdentityOAuth2Exception {

        String idpIssuerName = OAuth2Util.getIssuerLocation(tenantDomain);
        // Getting the issuer location if the provided tenant domain is an organization.
        try {
            if (OrganizationManagementUtil.isOrganization(tenantDomain)) {
                log.debug("Tenant domain is an organization. Retrieving organization level issuer location.");
                idpIssuerName = OAuth2OIDCConfigOrgUsageScopeUtils.getIssuerLocation(tenantDomain);
            }
        } catch (OrganizationManagementException e) {
            throw new IdentityOAuth2Exception("Error occurred while checking tenant domain : " +  tenantDomain +
                    " is belong to an organization", e);
        } catch (OAuth2OIDCConfigOrgUsageScopeMgtServerException e) {
            throw new IdentityOAuth2Exception("Error occurred while retrieving issuer location for tenant domain : " +
                    tenantDomain, e);
        }

        boolean audienceFound = audiences != null && audiences.contains(idpIssuerName);

        if (audienceFound) {
            return true;
        }

        // If the audience is not found in the audiences claim, check if the issuer alias value is present.
        String idpAlias = getIDPAlias(idp, tenantDomain);
        if (StringUtils.isEmpty(idpAlias)) {
            handleException(OAuth2ErrorCodes.INVALID_REQUEST, "Issuer name of the token issuer is not " +
                    "included as a audience. Alias of the local Identity Provider has not "
                    + "been configured for " + idp.getIdentityProviderName());
        }
        return audiences != null && audiences.stream().anyMatch(aud -> aud.equals(idpAlias));
    }

    /**
     * The default implementation creates the subject from the Sub attribute.
     * To translate between the federated and local user store, this may need some mapping.
     * Override if needed
     *
     * @param claimsSet all the JWT claims
     * @return The subject, to be used
     */
    protected String resolveSubject(JWTClaimsSet claimsSet) {

        return claimsSet.getSubject();
    }

    /**
     * Resolve subject user resident organization value.
     * @param claimsSet all the JWT claims.
     *
     * @return The organization of the subject user resides.
     */
    private String resolveUserResideOrgId(JWTClaimsSet claimsSet) {

        return Optional.ofNullable(claimsSet.getClaim(USER_ORG))
                .map(Object::toString)
                .orElse(null);
    }

    /**
     * Resolve subject user accessing organization value.
     * @param claimsSet all the JWT claims.
     *
     * @return The organization of the subject user accessing.
     */
    private String resolveUserAccessingOrgId(JWTClaimsSet claimsSet) {

        return Optional.ofNullable(claimsSet.getClaim(ORG_ID))
                .map(Object::toString)
                .orElse(null);
    }

    /**
     * Default implementation to get IDP from the issuer name in a specific tenant.
     *
     * @param tokReqMsgCtx OAuthTokenReqMessageContext to extract more information
     * @param jwtIssuer    issuer of the IDP
     * @param tenantDomain tenant domain
     * @return IdentityProvider with @jwtIssuer
     * @throws IdentityOAuth2Exception if an error occurred when getting IDP
     */
    protected IdentityProvider getIdentityProvider(OAuthTokenReqMessageContext tokReqMsgCtx, String jwtIssuer,
            String tenantDomain) throws IdentityOAuth2Exception {

        return getIDP(jwtIssuer, tenantDomain);
    }

    private void triggerAccountLinkFailedDiagnosticLog(String errorMessage) {

        DiagnosticLog.DiagnosticLogBuilder diagnosticLogBuilder =
                new DiagnosticLog.DiagnosticLogBuilder(
                        Constants.LogConstants.COMPONENT_ID,
                        Constants.LogConstants.ActionIDs.AUTHORIZE_LINKED_LOCAL_USER
                );
        diagnosticLogBuilder
                .resultMessage(errorMessage)
                .logDetailLevel(DiagnosticLog.LogDetailLevel.APPLICATION)
                .resultStatus(DiagnosticLog.ResultStatus.FAILED);
        LoggerUtils.triggerDiagnosticLogEvent(diagnosticLogBuilder);
    }

    private String getTenantDomain(OAuthTokenReqMessageContext tokReqMsgCtx) {

        String tenantDomain = tokReqMsgCtx.getOauth2AccessTokenReqDTO().getTenantDomain();
        if (StringUtils.isEmpty(tenantDomain)) {
            tenantDomain = MultitenantConstants.SUPER_TENANT_DOMAIN_NAME;
        }
        return tenantDomain;
    }

    private void handleJWTSubjectToken(OAuthTokenReqMessageContext tokReqMsgCtx, String tenantDomain,
                                       String requestedAudience, SignedJWT signedJWT, JWTClaimsSet claimsSet)
            throws IdentityOAuth2Exception {

        IdentityProvider identityProvider;

        String jwtIssuer = claimsSet.getIssuer();
        String subject = resolveSubject(claimsSet);
        List<String> audiences = claimsSet.getAudience();
        Map<String, Object> customClaims = new HashMap<>(claimsSet.getClaims());

        validateMandatoryClaims(claimsSet, subject);
        tokReqMsgCtx.addProperty(Constants.EXPIRY_TIME, claimsSet.getExpirationTime());

        identityProvider = getIdentityProvider(tokReqMsgCtx, jwtIssuer, tenantDomain);

        boolean isLocalIdentityProvider = Constants.LOCAL_IDP_NAME.equals(identityProvider.
                getIdentityProviderName());

        boolean isOrganization = isOrganization(tenantDomain);

        String issuerTenantDomain = tenantDomain;
        /*
         Handles the app to app token exchange in sub organization applications by getting the
         issuer's tenant domain.
        */
        if (isOrganization && isLocalIdentityProvider) {
            String clientId = claimsSet.getClaim(SUBJECT_TOKEN_CLIENT_ID) != null ?
                    claimsSet.getClaim(SUBJECT_TOKEN_CLIENT_ID).toString() : null;
            if (StringUtils.isNotEmpty(clientId)) {
                issuerTenantDomain = TokenExchangeUtils.resolveIssuerTenantDomain(jwtIssuer, clientId,
                        tenantDomain);
                if (log.isDebugEnabled()) {
                    log.debug("Resolved issuer tenant domain: " + issuerTenantDomain +
                            " for client: " + clientId);
                }
            } else {
                throw new IdentityOAuth2Exception("client_id claim is not found in the token to resolve " +
                        "issuer tenant domain");
            }
        }

        try {
            if (validateSignature(signedJWT, identityProvider, issuerTenantDomain)) {
                log.debug("Signature/MAC validated successfully.");
            } else {
                handleException(OAuth2ErrorCodes.INVALID_REQUEST, "Signature or Message Authentication "
                        + "invalid");
            }
        } catch (JOSEException e) {
            handleException(OAuth2ErrorCodes.INVALID_REQUEST, "Error when verifying signature", e);
        }
        checkJWTValidity(claimsSet);

        RequestParameter[] params = tokReqMsgCtx.getOauth2AccessTokenReqDTO().getRequestParameters();
        // Skip the issuer-in-audience check for locally issued tokens; the local issuer is already trusted.
        if (!isLocalIdentityProvider) {
            boolean audienceFound = validateAudience(audiences, identityProvider, requestedAudience, params,
                    tenantDomain);
            if (!audienceFound) {
                TokenExchangeUtils.handleClientException(Constants.TokenExchangeConstants.INVALID_TARGET,
                        "Invalid audience values provided");
            }
        }

        try {
            if (isOrganization && isLocalIdentityProvider) {
                /*
                 At this point, signature validation was performed using the issuer organization's resident
                 IDP to verify the subject token's authenticity. Now that the token is validated,
                 the identity provider is switched to the sub organization's own resident IDP so
                 that subsequent processing — custom claim validation, user resolution, and claim mapping —
                 is governed by the sub organization's configuration rather than the issuer organization.
                */
                identityProvider = IdentityProviderManager.getInstance().getResidentIdP(tenantDomain);
            }
        } catch (IdentityProviderManagementException e) {
            throw new IdentityOAuth2Exception(String.format(Constants.ERROR_GET_RESIDENT_IDP, tenantDomain), e);
        }

        boolean customClaimsValidated = validateCustomClaims(claimsSet.getClaims(), identityProvider, params);
        if (!customClaimsValidated) {
            handleException(OAuth2ErrorCodes.INVALID_REQUEST, "Custom Claims in the JWT were invalid");
        }

        TokenExchangeUtils.setAuthorizedUser(tokReqMsgCtx, identityProvider, subject, claimsSet);
        if (log.isDebugEnabled()) {
            log.debug("Subject(sub) found in JWT: " + subject + " and set as the Authorized User.");
        }

        handleRequestedScopes(tokReqMsgCtx, claimsSet, isLocalIdentityProvider, tenantDomain);
        enrichCustomClaims(customClaims, identityProvider, params);
        log.debug("Subject JWT Token was validated successfully");
        if (OAuth2Util.isOIDCAuthzRequest(tokReqMsgCtx.getScope())) {
            handleCustomClaims(tokReqMsgCtx, customClaims, identityProvider, tenantDomain);
        }
    }

    private void validateRequestedTokenType(String requestedTokenType) throws IdentityOAuth2Exception {

        if (!(Constants.TokenExchangeConstants.JWT_TOKEN_TYPE.equals(requestedTokenType)
                || Constants.TokenExchangeConstants.ACCESS_TOKEN_TYPE.equals(requestedTokenType))) {
            handleException(OAuth2ErrorCodes.INVALID_REQUEST,
                    "Unsupported requested token type : " + requestedTokenType + " provided");
        }
    }

    private void setValidityPeriod(String validityPeriodProp) {

        if (StringUtils.isNotBlank(validityPeriodProp)) {
            try {
                validityPeriodInMin = Integer.parseInt(validityPeriodProp);
            } catch (NumberFormatException e) {
                validityPeriodInMin = Constants.DEFAULT_IAT_VALIDITY_PERIOD_IN_MIN;
                log.error("Invalid value: " + validityPeriodProp + " is set for IAT validity period. Using "
                        + "default value: " + validityPeriodInMin + " minutes.", e);
            }
        } else {
            validityPeriodInMin = Constants.DEFAULT_IAT_VALIDITY_PERIOD_IN_MIN;
            if (log.isDebugEnabled()) {
                log.debug("Empty value is set for IAT validity period. Using default value: " + validityPeriodInMin
                        + " minutes.");
            }
        }
    }

    private void validateMandatoryClaims(JWTClaimsSet claimsSet, String subject) throws IdentityOAuth2Exception {

        if (StringUtils.isEmpty(claimsSet.getIssuer())) {
            handleException(OAuth2ErrorCodes.INVALID_REQUEST, "Mandatory field - Issuer is empty in the given JWT");
        }
        if (claimsSet.getExpirationTime() == null) {
            handleException(OAuth2ErrorCodes.INVALID_REQUEST, "Mandatory field - Expiration time is empty in the "
                    + "given JWT");
        }
        if (StringUtils.isEmpty(subject)) {
            handleException(OAuth2ErrorCodes.INVALID_REQUEST, "Mandatory field - Subject is empty in the given JWT");
        }
        if (claimsSet.getAudience() == null) {
            handleException(OAuth2ErrorCodes.INVALID_REQUEST, "Mandatory field - Audience is empty in the given JWT");
        }
    }

    private void checkJWTValidity(JWTClaimsSet claimsSet) throws IdentityOAuth2Exception {

        long currentTimeInMillis = System.currentTimeMillis();
        long timeStampSkewMillis = OAuthServerConfiguration.getInstance().getTimeStampSkewInSeconds() * 1000;
        checkExpirationTime(claimsSet.getExpirationTime(), currentTimeInMillis, timeStampSkewMillis);
        checkNotBeforeTime(claimsSet.getNotBeforeTime(), currentTimeInMillis, timeStampSkewMillis);
        validateIssuedAtTime(claimsSet.getIssueTime(), currentTimeInMillis, timeStampSkewMillis, validityPeriodInMin);
    }

    /**
     * Resolves the client id of the application an actor token was issued to, from the azp claim, or the client_id
     * claim when azp is not present.
     *
     * @param actorClaimsSet Claims of the actor token.
     * @return Client id of the application.
     * @throws IdentityOAuth2Exception If neither claim is present.
     */
    private String resolveActorClientId(JWTClaimsSet actorClaimsSet) throws IdentityOAuth2Exception {

        String clientId = actorClaimsSet.getClaim(AZP) != null ? actorClaimsSet.getClaim(AZP).toString() : null;
        if (StringUtils.isBlank(clientId)) {
            clientId = actorClaimsSet.getClaim(SUBJECT_TOKEN_CLIENT_ID) != null ?
                    actorClaimsSet.getClaim(SUBJECT_TOKEN_CLIENT_ID).toString() : null;
        }
        if (StringUtils.isBlank(clientId)) {
            handleException(OAuth2ErrorCodes.INVALID_REQUEST,
                    "Unable to resolve the client id from the given Actor Token");
        }
        return clientId;
    }

    private boolean isOrganization(String tenantDomain) throws IdentityOAuth2Exception {

        try {
            return OrganizationManagementUtil.isOrganization(tenantDomain);
        } catch (OrganizationManagementException e) {
            throw new IdentityOAuth2Exception("Error while checking whether the given tenant : " + tenantDomain +
                    " is an organization", e);
        }
    }
}
