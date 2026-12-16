package run.halo.oauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Mono;
import run.halo.app.core.extension.AuthProvider;
import run.halo.app.extension.ConfigMap;
import run.halo.app.extension.Metadata;
import run.halo.app.extension.ReactiveExtensionClient;

@ExtendWith(MockitoExtension.class)
class SsoAuthProviderSettingsWatcherTest {

    @Mock
    private ReactiveExtensionClient client;

    @Test
    void synchronizeUpdatesDisplayNameAndLogo() {
        SsoAuthProviderSettingsWatcher watcher =
            new SsoAuthProviderSettingsWatcher(client);
        ConfigMap configMap = configMap(
            "{\"displayName\":\"Company Login\",\"logo\":\"https://example.com/logo.svg\"}");
        AuthProvider authProvider = authProvider("SSO",
            SsoAuthProviderSettingsWatcher.DEFAULT_LOGO);
        when(client.fetch(eq(AuthProvider.class), eq("sso")))
            .thenReturn(Mono.just(authProvider));
        when(client.update(authProvider)).thenReturn(Mono.just(authProvider));

        watcher.synchronize(configMap).block();

        assertThat(authProvider.getSpec().getDisplayName()).isEqualTo("Company Login");
        assertThat(authProvider.getSpec().getLogo()).isEqualTo("https://example.com/logo.svg");
        verify(client).update(authProvider);
    }

    @Test
    void synchronizeUsesDefaultsWhenSettingsAreEmpty() {
        SsoAuthProviderSettingsWatcher watcher =
            new SsoAuthProviderSettingsWatcher(client);
        ConfigMap configMap = configMap("{}");
        AuthProvider authProvider = authProvider("Company Login", "https://example.com/logo.svg");
        when(client.fetch(eq(AuthProvider.class), eq("sso")))
            .thenReturn(Mono.just(authProvider));
        when(client.update(authProvider)).thenReturn(Mono.just(authProvider));

        watcher.synchronize(configMap).block();

        assertThat(authProvider.getSpec().getDisplayName())
            .isEqualTo(SsoAuthProviderSettingsWatcher.DEFAULT_DISPLAY_NAME);
        assertThat(authProvider.getSpec().getLogo())
            .isEqualTo(SsoAuthProviderSettingsWatcher.DEFAULT_LOGO);
        verify(client).update(authProvider);
    }

    private static ConfigMap configMap(String settings) {
        ConfigMap configMap = new ConfigMap();
        configMap.setMetadata(new Metadata());
        configMap.getMetadata().setName(SsoAuthProviderSettingsWatcher.CONFIG_MAP_NAME);
        configMap.setData(Map.of(SsoAuthProviderSettingsWatcher.CONFIG_GROUP, settings));
        return configMap;
    }

    private static AuthProvider authProvider(String displayName, String logo) {
        AuthProvider authProvider = new AuthProvider();
        authProvider.setMetadata(new Metadata());
        authProvider.getMetadata().setName(SsoAuthProviderSettingsWatcher.AUTH_PROVIDER_NAME);
        authProvider.setSpec(new AuthProvider.AuthProviderSpec());
        authProvider.getSpec().setDisplayName(displayName);
        authProvider.getSpec().setLogo(logo);
        return authProvider;
    }
}
