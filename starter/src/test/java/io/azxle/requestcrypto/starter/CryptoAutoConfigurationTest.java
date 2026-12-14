package io.azxle.requestcrypto.starter;

import io.azxle.requestcrypto.core.CryptoService;
import io.azxle.requestcrypto.core.CryptoSessionStore;
import io.azxle.requestcrypto.starter.web.CryptoController;
import io.azxle.requestcrypto.starter.web.CryptoRequestFilter;
import io.azxle.requestcrypto.starter.web.CryptoResponseBodyAdvice;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.jackson.JacksonAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 自动配置冒烟测试：验证 ec.crypto.enabled 开关对组件装配的控制，以及默认启用时全组件就位。
 *
 * @author: azxle
 * @date: 2026-12-11
 */
class CryptoAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(JacksonAutoConfiguration.class, CryptoAutoConfiguration.class));

    @Test
    void 默认启用时装配全部组件() {
        runner.run(context -> assertThat(context)
                .hasSingleBean(CryptoService.class)
                .hasSingleBean(CryptoSessionStore.class)
                .hasSingleBean(CryptoController.class)
                .hasSingleBean(CryptoRequestFilter.class)
                .hasSingleBean(CryptoResponseBodyAdvice.class)
                .hasBean("cryptoRequestFilterRegistration"));
    }

    @Test
    void 关闭开关时不装配加密组件() {
        runner.withPropertyValues("ec.crypto.enabled=false")
                .run(context -> assertThat(context)
                        .doesNotHaveBean(CryptoService.class)
                        .doesNotHaveBean(CryptoController.class)
                        .doesNotHaveBean(CryptoRequestFilter.class)
                        .doesNotHaveBean(CryptoResponseBodyAdvice.class));
    }

    @Test
    void 设为redis时启动失败并提示需自行提供实现() {
        runner.withPropertyValues("ec.crypto.store=redis")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasMessageContaining("RedisCryptoSessionStore 仅为骨架");
                });
    }

    @Test
    void 未知store取值启动失败() {
        runner.withPropertyValues("ec.crypto.store=jdbc")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure())
                            .hasMessageContaining("不支持的 ec.crypto.store 取值");
                });
    }
}
