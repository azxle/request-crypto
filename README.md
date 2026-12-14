# request-crypto

> 面向 Web/App 的 HTTP 请求/响应报文加密内核：先握手协商会话密钥，再用方向分离的密钥对请求体与响应体分别做认证加密。

Java 内核 · Node 与浏览器前端 · Spring Boot 接线层 · 双端黄金向量互解 · 配合 TLS 使用，不替代 TLS

仓库：[gitee.com/azxle/request-crypto](https://gitee.com/azxle/request-crypto)　|　镜像：[github.com/azxle/request-crypto](https://github.com/azxle/request-crypto)　|　协议：Apache-2.0

**命名说明**：本仓库与 GitHub/npm 上已有的 `envelope-crypto`（Kevin Webster 的 JSON 信封加密库）无关。这里做的是传输报文加密，不是 JSON 信封格式。

## 协议

| 环节 | 算法与参数 |
|---|---|
| 密钥协商 | RSA-3072，OAEP 填充（SHA-256、MGF1-SHA256） |
| 会话密钥派生 | HKDF-SHA256，方向分离 `EC1:C2S` 与 `EC1:S2C` |
| 数据加密 | AES-256-GCM，12 字节 IV，128 位 tag |

AAD 把请求元数据绑进认证标签，防止跨接口重放与路径篡改：

```
EC1|{REQUEST|RESPONSE}|{METHOD}|{PATH}|{sessionId}|{ts}|{nonce}
```

会话证明用于让客户端验证服务端确实持有同一主密钥：

```
HMAC-SHA256(masterKey, "EC1:SESSION|{sessionId}|{serverRandomBase64Url}|{expiresAt}")
```

协议前缀 `EC1` 是版本标记：升级协议时同步更换 magic，前端、后端与黄金向量三处一起改。

## 安装

两个 Maven 模块与 npm 包尚未发布到公共仓库，先本地构建再引入。

```bash
# 后端：装入本地 Maven 仓库（会连带安装内核，starter 依赖它）
mvn -f java/pom.xml install
mvn -f starter/pom.xml install

# 前端：打成 tarball 后按文件路径引入
cd js && npm install && npm pack
```

后端在 `pom.xml` 声明依赖：

```xml
<dependency>
    <groupId>io.azxle</groupId>
    <artifactId>request-crypto-spring-boot-starter</artifactId>
    <version>0.1.0</version>
</dependency>
```

前端引入打出的 tarball：

```bash
npm install /path/to/azxle-request-crypto-0.1.0.tgz
```

## 快速开始

后端引入 starter 后即自动装配：注册 `/crypto/bootstrap` 与 `/crypto/session` 两个握手端点，并对非白名单请求解密、对响应加密。最小配置：

```yaml
ec:
  crypto:
    enabled: true
    whitelist:
      - /actuator/health
    public-key-pem: ${CRYPTO_PUBLIC_KEY_PEM}   # 生产显式注入，勿依赖自动生成
    private-key-pem: ${CRYPTO_PRIVATE_KEY_PEM}
```

前端把宿主的 axios 实例传进来挂拦截器，握手与会话缓存由拦截器负责：

```js
import {createCryptoAdapter} from '@azxle/request-crypto/core/adapter'
import {attachCryptoInterceptors} from '@azxle/request-crypto/core/interceptor'

const adapter = await createCryptoAdapter({provider: 'webcrypto'})  // 或 'forge'
attachCryptoInterceptors(axiosInstance, {adapter, baseUrl: ''})
```

## 配置项

前缀 `ec.crypto`。

| 配置 | 默认值 | 说明 |
|---|---|---|
| `enabled` | `true` | 关闭时不装配任何加密组件 |
| `public-key-pem` | 空 | 服务端 RSA 公钥（SPKI PEM）。与私钥一起留空则临时生成密钥对 |
| `private-key-pem` | 空 | 服务端 RSA 私钥（PKCS#8 PEM） |
| `ttl-seconds` | `900` | 会话存活秒数 |
| `max-timestamp-skew-seconds` | `300` | 请求时间戳允许的偏差秒数，超出即 401 |
| `max-body-bytes` | `2097152` | 请求体上限，读取过程中超限即 413，不会整体读入内存 |
| `whitelist` | `/api/users`、`/api/users/list` | 免加解密路径，Ant 风格匹配。**默认为占位示例，必须改成你的真实路由** |
| `store` | `memory` | 会话存储类型。`memory` 为内置内存实现；`redis` 无内置实现，需宿主自行声明 `CryptoSessionStore` Bean 覆盖，否则启动即失败 |

属性名按 Spring Boot 规范写成 kebab-case，camelCase 同样可绑定。

握手端点 `/crypto/` 前缀恒定放行，不受 `whitelist` 影响。

## 目录

仓库根目录：

```text
request-crypto/
├── java/          Maven 模块 request-crypto-core（协议内核，零框架依赖）
├── js/            npm 包 @azxle/request-crypto（纯 ESM，无构建步骤）
├── starter/       Maven 模块 request-crypto-spring-boot-starter（依赖 java 内核）
├── LICENSE        Apache-2.0 全文
├── NOTICE         第三方依赖许可声明
├── README.md
├── .gitattributes 行尾统一为 LF
└── .gitignore
```

### java/

```text
java/
├── pom.xml
└── src/
    ├── main/java/io/azxle/requestcrypto/core/
    │   ├── CryptoService.java         引擎：OAEP 包装解包、HKDF 派生、GCM 加解密、会话建立
    │   ├── CryptoAlgorithm.java       协议常量与 AAD 拼接
    │   ├── CryptoEnvelope.java        线上信封字段载体
    │   ├── CryptoSession.java         会话：主密钥、双向密钥与过期时间
    │   ├── CryptoSessionStore.java    存储抽象（Redis 由宿主实现）
    │   └── CryptoException.java       统一异常与错误码
    └── test/
        ├── java/io/azxle/requestcrypto/core/CryptoServiceTest.java
        └── resources/crypto/vectors-v1.json
```

### js/

```text
js/
├── package.json
├── package-lock.json
└── src/utils/crypto/
    ├── core/
    │   ├── envelope.js       常量、Base64URL、AAD、载荷序列化与信封校验
    │   ├── hkdf.js           HKDF-SHA256 派生
    │   ├── csprng.js         安全随机源与不支持异常
    │   ├── adapter.js        provider 装配、请求加密、响应解密
    │   ├── session.js        serverProof 与公钥指纹校验
    │   ├── handshake.js      bootstrap + session 握手建会话
    │   └── interceptor.js    axios 拦截器：自动握手、按 TTL 重建
    └── providers/
        ├── webCrypto.js      Web Crypto API 实现
        └── forge.js          node-forge 实现（Node 或旧环境）
```

测试在 `js/tests/crypto/`，共享向量在 `js/tests/fixtures/crypto-vectors-v1.json`。

### starter/

```text
starter/
├── pom.xml
├── run-test.sh        离线编译主源与测试源，跑传入的测试类
├── verify-starter.sh  离线编译并只跑自动配置冒烟测试
└── src/
    ├── main/java/io/azxle/requestcrypto/starter/
    │   ├── CryptoProperties.java          ec.crypto.* 配置项
    │   ├── CryptoAutoConfiguration.java   条件装配：密钥对、会话存储、过滤器注册
    │   ├── web/
    │   │   ├── CryptoController.java          /crypto/bootstrap 与 /crypto/session
    │   │   ├── CryptoRequestFilter.java       解析信封、校验时效与重放、解密回塞请求体
    │   │   ├── CryptoResponseBodyAdvice.java  响应体加密为信封
    │   │   └── ErrorResponder.java            中立错误响应 DTO
    │   └── store/
    │       ├── InMemoryCryptoSessionStore.java  默认内存实现
    │       └── RedisCryptoSessionStore.java     骨架，未内置实现
    ├── main/resources/META-INF/spring/
    │   └── org.springframework.boot.autoconfigure.AutoConfiguration.imports
    └── test/java/io/azxle/requestcrypto/starter/
        ├── CryptoAutoConfigurationTest.java
        └── web/
            ├── CryptoControllerSessionTest.java
            └── CryptoEndToEndTest.java
```

## 测试

```bash
mvn -f java/pom.xml install      # 先装入本地仓库，starter 依赖它
mvn -f java/pom.xml test         # 内核
mvn -f starter/pom.xml test      # 接线层
cd js && npm install && npm test # 前端，Node ≥18
```

前端唯一运行时依赖是 node-forge，`package.json` 钉死 `1.4.4`（无传递依赖），`package-lock.json` 一并提交以锁定该版本。

## 范围与边界

**包含**：协议常量与加解密原语、握手端点与会话存储抽象、Spring Boot 接线层、前端拦截器与两个 provider 实现。

**不含**（均属集成方职责，本库有意不内置）：

- **Redis 会话存储的具体实现**：内核只约定 `CryptoSessionStore` 接口，starter 默认提供内存实现；`RedisCryptoSessionStore` 是待接入的骨架，需宿主按自身存储选型实现并覆盖该 Bean。
- **CORS、XSS 等 Web 安全策略**：由宿主应用统一处理，不在报文加密内核的职责边界内。

## 接入自己的项目时

黄金向量里的路由与用户名（`/api/users`、`alice`）都是占位假数据，不指向任何真实业务。落地时按下面几类替换：

- **接口路径**：路径参与 AAD 运算，请把示例路由换成真实接口路径，并保证**前后端使用完全一致的 method 与 path**（大小写、前导斜杠、结尾斜杠都要一样），否则解密时 tag 校验必然失败。
- **请求白名单**：`ec.crypto.whitelist` 默认为占位路径，务必改为你实际不需要加解密的接口（如健康检查、静态资源、登录前的握手端点）。
- **密钥来源**：生产环境显式注入 `public-key-pem` 与 `private-key-pem`，不要让自动配置临时生成——那样重启即失效、多实例之间也不互通。
- **黄金向量**：`vectors-v1.json` 仅用于跨端兼容性自测，不参与生产逻辑。若改动了协议常量（magic、HKDF info、AAD 拼接顺序）或换成自己的样例数据，**必须重新生成向量**，并保持 java 与 js 两份逐字节一致、两端测试同时重跑通过——只改一端会让互解断言失效而不易察觉。

## 前端拦截器行为

`attachCryptoInterceptors` 会自动完成 bootstrap/session 握手、缓存会话并按 TTL 到期重建，请求体加密为信封、响应信封解密回业务对象。可调项：

| 选项 | 默认 | 说明 |
|---|---|---|
| `adapter` | 必填 | 已创建的 crypto adapter，决定走 Web Crypto 还是 forge |
| `baseUrl` | `''` | 握手请求的根地址 |
| `exclude` | 两个握手端点 | 明文放行路径，支持字符串前缀 `**` 与正则 |
| `resolvePath` | 从 `config.url` 去 origin 去 query | 还原成服务端 `getRequestURI` 口径的 path |
| `fetchImpl` | `globalThis.fetch` | 握手用的 fetch 实现 |
| `verifyFingerprint` | `true` | 是否校验 bootstrap 返回的公钥指纹 |
| `refreshBeforeSeconds` | `30` | 会话到期前多少秒重建 |
| `getSession` / `setSession` | 内置内存缓存 | 外部会话存储钩子，用于 SSR 或多实例共享 |

若需自行控制信封，可直接调用 `establishSession`、`encryptRequestPayload`、`decryptResponseEnvelope`。注意响应侧走 `s2cKey` 与 `responseAad`，解出后直接 `JSON.parse`，与请求侧的 `{query, body}` 载荷格式不同。

## 许可

Copyright 2026 azxle

本项目基于 Apache License 2.0 授权。使用本软件即表示你已阅读并同意该许可证条款，完整文本见仓库根目录的 `LICENSE` 文件，亦可从 <http://www.apache.org/licenses/LICENSE-2.0> 获取副本。

除非适用法律要求或书面同意，本软件按“原样”分发，不提供任何明示或默示的担保。具体权利与限制见该许可证。

第三方依赖的许可声明见 `NOTICE`。
