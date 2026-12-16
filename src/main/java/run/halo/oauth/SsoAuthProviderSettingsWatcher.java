package run.halo.oauth;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import java.util.concurrent.atomic.AtomicBoolean;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;
import run.halo.app.core.extension.AuthProvider;
import run.halo.app.extension.ConfigMap;
import run.halo.app.extension.Extension;
import run.halo.app.extension.ReactiveExtensionClient;
import run.halo.app.extension.Watcher;
import run.halo.app.infra.utils.JsonUtils;

@Slf4j
@Component
public class SsoAuthProviderSettingsWatcher implements Watcher {

    static final String CONFIG_MAP_NAME = "oauth2-sso-config";
    static final String CONFIG_GROUP = "ssoOauth";
    static final String AUTH_PROVIDER_NAME = "sso";
    static final String DEFAULT_DISPLAY_NAME = "SSO";
    static final String DEFAULT_LOGO = "/plugins/plugin-oauth2/assets/static/sso.svg";

    private final ReactiveExtensionClient client;
    private final AtomicBoolean disposed = new AtomicBoolean();
    private volatile Runnable disposeHook = () -> { };

    public SsoAuthProviderSettingsWatcher(ReactiveExtensionClient client) {
        this.client = client;
    }

    @PostConstruct
    void start() {
        client.watch(this);
        client.fetch(ConfigMap.class, CONFIG_MAP_NAME)
            .flatMap(this::synchronize)
            .subscribe(
                unused -> { },
                error -> log.error("Failed to sync SSO authentication provider settings", error)
            );
    }

    @PreDestroy
    void stop() {
        dispose();
    }

    @Override
    public void onAdd(Extension extension) {
        if (!isDisposed() && extension instanceof ConfigMap configMap) {
            synchronize(configMap).subscribe(
                unused -> { },
                error -> log.error("Failed to sync SSO authentication provider settings", error)
            );
        }
    }

    @Override
    public void onUpdate(Extension oldExtension, Extension newExtension) {
        onAdd(newExtension);
    }

    @Override
    public void registerDisposeHook(Runnable disposeHook) {
        this.disposeHook = disposeHook;
    }

    Mono<Void> synchronize(ConfigMap configMap) {
        return Mono.defer(() -> {
            if (!CONFIG_MAP_NAME.equals(configMap.getMetadata().getName())) {
                return Mono.empty();
            }

            var data = configMap.getData();
            String configJson = data == null ? "{}" : data.getOrDefault(CONFIG_GROUP, "{}");
            var settings = JsonUtils.jsonToObject(configJson, SsoPresentationConfig.class);
            String displayName = StringUtils.defaultIfBlank(
                settings.displayName(), DEFAULT_DISPLAY_NAME);
            String logo = StringUtils.defaultIfBlank(settings.logo(), DEFAULT_LOGO);

            return client.fetch(AuthProvider.class, AUTH_PROVIDER_NAME)
                .switchIfEmpty(Mono.error(new IllegalStateException(
                    "SSO authentication provider not found")))
                .flatMap(authProvider -> {
                    var spec = authProvider.getSpec();
                    if (displayName.equals(spec.getDisplayName())
                        && logo.equals(spec.getLogo())) {
                        return Mono.empty();
                    }
                    spec.setDisplayName(displayName);
                    spec.setLogo(logo);
                    return client.update(authProvider).then();
                });
        });
    }

    @Override
    public void dispose() {
        if (disposed.compareAndSet(false, true)) {
            disposeHook.run();
        }
    }

    @Override
    public boolean isDisposed() {
        return disposed.get();
    }

    record SsoPresentationConfig(String displayName, String logo) {
    }
}
