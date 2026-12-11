/*
 * Copyright (c) 2026, WSO2 LLC. (http://www.wso2.com) All Rights Reserved.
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
 * under the License
 */

package org.wso2.carbon.identity.oauth2.grant.token.exchange.utils;

import org.mockito.MockedStatic;
import org.testng.Assert;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;
import org.wso2.carbon.base.CarbonBaseConstants;
import org.wso2.carbon.context.PrivilegedCarbonContext;
import org.wso2.carbon.identity.core.util.IdentityUtil;
import org.wso2.carbon.identity.oauth.dao.OAuthAppDO;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2ClientException;
import org.wso2.carbon.identity.oauth2.IdentityOAuth2Exception;
import org.wso2.carbon.identity.oauth2.config.models.IssuerDetails;
import org.wso2.carbon.identity.oauth2.config.utils.OAuth2OIDCConfigOrgUsageScopeUtils;
import org.wso2.carbon.identity.oauth2.grant.token.exchange.Constants;
import org.wso2.carbon.identity.oauth2.util.OAuth2Util;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.file.Paths;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.X509Certificate;

import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * Unit tests for {@link TokenExchangeUtils}.
 */
public class TokenExchangeUtilsTest {

    private static final String EXPIRED_MESSAGE = "X509Certificate has expired.";
    private static final String NOT_YET_VALID_MESSAGE = "X509Certificate is not yet valid.";

    /**
     * Values of the EnforceCertificateExpiryTimeValidity config for which the expiry check must
     * still be performed. Only an explicit "false" disables it; an unset or blank value must not.
     */
    @DataProvider(name = "enforcingConfigValues")
    public Object[][] enforcingConfigValues() {

        return new Object[][]{{null}, {""}, {"true"}, {"TRUE"}};
    }

    @Test(description = "Expiry check is skipped when the config is explicitly disabled.")
    public void testExpiryCheckSkippedWhenConfigDisabled() throws Exception {

        X509Certificate certificate = mock(X509Certificate.class);
        doThrow(new CertificateExpiredException()).when(certificate).checkValidity();

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class)) {
            identityUtil.when(() -> IdentityUtil.getProperty(Constants.ENFORCE_CERTIFICATE_VALIDITY))
                    .thenReturn("false");
            checkCertificateValidity(certificate);
        }
        verify(certificate, never()).checkValidity();
    }

    @Test(description = "A not yet valid certificate is also accepted when the config is disabled.")
    public void testNotYetValidCheckSkippedWhenConfigDisabled() throws Exception {

        X509Certificate certificate = mock(X509Certificate.class);
        doThrow(new CertificateNotYetValidException()).when(certificate).checkValidity();

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class)) {
            identityUtil.when(() -> IdentityUtil.getProperty(Constants.ENFORCE_CERTIFICATE_VALIDITY))
                    .thenReturn("false");
            checkCertificateValidity(certificate);
        }
        verify(certificate, never()).checkValidity();
    }

    @Test(dataProvider = "enforcingConfigValues",
            description = "An expired certificate is rejected unless the config is explicitly disabled.")
    public void testExpiredCertificateRejected(String configValue) throws Exception {

        X509Certificate certificate = mock(X509Certificate.class);
        doThrow(new CertificateExpiredException()).when(certificate).checkValidity();

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class)) {
            identityUtil.when(() -> IdentityUtil.getProperty(Constants.ENFORCE_CERTIFICATE_VALIDITY))
                    .thenReturn(configValue);
            try {
                checkCertificateValidity(certificate);
                Assert.fail("Expected an IdentityOAuth2Exception for config value: " + configValue);
            } catch (IdentityOAuth2Exception e) {
                Assert.assertEquals(e.getMessage(), EXPIRED_MESSAGE);
            }
        }
        verify(certificate, times(1)).checkValidity();
    }

    @Test(description = "A not yet valid certificate is rejected when the check is enforced.")
    public void testNotYetValidCertificateRejected() throws Exception {

        X509Certificate certificate = mock(X509Certificate.class);
        doThrow(new CertificateNotYetValidException()).when(certificate).checkValidity();

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class)) {
            identityUtil.when(() -> IdentityUtil.getProperty(Constants.ENFORCE_CERTIFICATE_VALIDITY))
                    .thenReturn("true");
            try {
                checkCertificateValidity(certificate);
                Assert.fail("Expected an IdentityOAuth2Exception for a not yet valid certificate.");
            } catch (IdentityOAuth2Exception e) {
                Assert.assertEquals(e.getMessage(), NOT_YET_VALID_MESSAGE);
            }
        }
    }

    @Test(description = "A valid certificate is accepted while the check is enforced.")
    public void testValidCertificateAcceptedWhenEnforced() throws Exception {

        X509Certificate certificate = mock(X509Certificate.class);
        doNothing().when(certificate).checkValidity();

        try (MockedStatic<IdentityUtil> identityUtil = mockStatic(IdentityUtil.class)) {
            identityUtil.when(() -> IdentityUtil.getProperty(Constants.ENFORCE_CERTIFICATE_VALIDITY))
                    .thenReturn("true");
            checkCertificateValidity(certificate);
        }
        verify(certificate, times(1)).checkValidity();
    }

    /**
     * Invokes the private TokenExchangeUtils#checkCertificateValidity method, unwrapping any
     * exception thrown by the method itself so tests can assert on it directly.
     */
    private void checkCertificateValidity(X509Certificate certificate) throws Exception {

        Method method = TokenExchangeUtils.class
                .getDeclaredMethod("checkCertificateValidity", X509Certificate.class);
        method.setAccessible(true);
        try {
            method.invoke(null, certificate);
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof Exception) {
                throw (Exception) cause;
            }
            throw e;
        }
    }

    private static final String ROOT_TENANT_DOMAIN = "carbon.super";
    private static final String ORG_TENANT_DOMAIN = "b1d4c5a2-7e3f-4a8b-9c1d-2e3f4a5b6c7d";
    private static final String ORG_ISSUER = "https://localhost:9443/t/carbon.super/o/" + ORG_TENANT_DOMAIN +
            "/oauth2/token";
    private static final String ROOT_ISSUER = "https://localhost:9443/oauth2/token";
    private static final String CLIENT_ID = "org-app-client-id";

    /**
     * Rows: JWT issuer, issuer tenant domain configured on the app (null when the app has no token issuer
     * configured), expected tenant domain (null when the token must be rejected).
     */
    @DataProvider(name = "issuerTenantDomainData")
    public Object[][] issuerTenantDomainData() {

        return new Object[][]{
                // The app uses the organization as its token issuer.
                {ORG_ISSUER, ORG_TENANT_DOMAIN, ORG_TENANT_DOMAIN},
                // The app uses the root organization as its token issuer.
                {ROOT_ISSUER, ROOT_TENANT_DOMAIN, ROOT_TENANT_DOMAIN},
                // The JWT issuer does not match the token issuer configured on the app.
                {ROOT_ISSUER, ORG_TENANT_DOMAIN, null},
                // No token issuer configured: the token is issued and signed by the root tenant of the request.
                {ROOT_ISSUER, null, ROOT_TENANT_DOMAIN},
                // No token issuer configured, and the JWT issuer is not the root tenant's issuer.
                {ORG_ISSUER, null, null},
        };
    }

    @Test(dataProvider = "issuerTenantDomainData",
            description = "The tenant domain that issued and signed a token of an organization application.")
    public void testResolveIssuerTenantDomain(String jwtIssuer, String configuredIssuerTenantDomain,
                                              String expectedTenantDomain) throws Exception {

        OAuthAppDO oAuthAppDO = new OAuthAppDO();
        if (configuredIssuerTenantDomain != null) {
            IssuerDetails issuerDetails = new IssuerDetails();
            issuerDetails.setIssuerTenantDomain(configuredIssuerTenantDomain);
            oAuthAppDO.setIssuerDetails(issuerDetails);
        }
        String carbonHome = Paths.get(System.getProperty("user.dir"), "target", "test-classes").toString();
        System.setProperty(CarbonBaseConstants.CARBON_HOME, carbonHome);
        System.setProperty(CarbonBaseConstants.CARBON_CONFIG_DIR_PATH, Paths.get(carbonHome, "conf").toString());
        try (MockedStatic<OAuth2Util> oAuth2Util = mockStatic(OAuth2Util.class);
             MockedStatic<OAuth2OIDCConfigOrgUsageScopeUtils> issuerUtils =
                     mockStatic(OAuth2OIDCConfigOrgUsageScopeUtils.class)) {
            oAuth2Util.when(() -> OAuth2Util.getAppInformationByClientId(CLIENT_ID, ORG_TENANT_DOMAIN))
                    .thenReturn(oAuthAppDO);
            oAuth2Util.when(() -> OAuth2Util.getIdTokenIssuer(ROOT_TENANT_DOMAIN)).thenReturn(ROOT_ISSUER);
            issuerUtils.when(() -> OAuth2OIDCConfigOrgUsageScopeUtils.getIssuerLocation(ORG_TENANT_DOMAIN))
                    .thenReturn(ORG_ISSUER);
            issuerUtils.when(() -> OAuth2OIDCConfigOrgUsageScopeUtils.getIssuerLocation(ROOT_TENANT_DOMAIN))
                    .thenReturn(ROOT_ISSUER);
            PrivilegedCarbonContext.startTenantFlow();
            try {
                // The root tenant of the organization, as on a token request to the organization.
                PrivilegedCarbonContext.getThreadLocalCarbonContext().setTenantDomain(ROOT_TENANT_DOMAIN);
                String tenantDomain = TokenExchangeUtils.resolveIssuerTenantDomain(jwtIssuer, CLIENT_ID,
                        ORG_TENANT_DOMAIN);
                Assert.assertNotNull(expectedTenantDomain, "The token should be rejected: " + jwtIssuer);
                Assert.assertEquals(tenantDomain, expectedTenantDomain);
            } catch (IdentityOAuth2ClientException e) {
                Assert.assertNull(expectedTenantDomain, "The token should be accepted: " + e.getMessage());
            } finally {
                PrivilegedCarbonContext.endTenantFlow();
            }
        }
    }
}
