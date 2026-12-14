# request-crypto

HTTP 请求/响应报文加密内核。**与 GitHub/npm 上已有的 `envelope-crypto`（Kevin Webster 的 JSON 信封加密）无关**——本仓库做的是 Web/App 端的**传输报文加密**，配合 TLS 使用，不替代 TLS。

仓库：[gitee.com/azxle/request-crypto](https://gitee.com/azxle/request-crypto)　|　镜像：[github.com/azxle/request-crypto](https://github.com/azxle/request-crypto)　|　协议：Apache-2.0

## 协议

- 密钥协商：RSA-3072 + OAEP（SHA-256、MGF1-SHA256）
- 会话密钥派生：HKDF-SHA256，方向分离 `EC1:C2S` / `EC1:S2C`
- 数据加密：AES-256-GCM，12 字节 IV，128 位 tag
- AAD：`EC1|{REQUEST|RESPONSE}|{METHOD}|{PATH}|{sessionId}|{ts}|{nonce}`
- 会话证明：`EC1:SESSION|{sessionId}|{serverRandomBase64Url}|{expiresAt}` 经 HMAC-SHA256(masterKey) 输出

协议前缀 `EC1` = Envelope-Crypto v1，是版本标记（升级协议时同步换 magic，前后端和向量一起改）。

## 目录

```
java/               io.azxle:request-crypto-core  （Maven 模块）
  src/main/java/io/azxle/requestcrypto/core/
    CryptoService.java          # 引擎：HKDF / GCM / OAEP / 会话证明
    CryptoAlgorithm.java        # 常量 + AAD 拼接
    CryptoEnvelope.java         # 线上信封结构
    CryptoSession.java          # 会话（key + 过期时间）
    CryptoSessionStore.java     # 存储抽象（Redis 由宿主实现）
    CryptoException.java
  src/test/... CryptoServiceTest.java   # 内核测试，含前后端共享黄金向量校验
  src/test/resources/crypto/vectors-v1.json

js/                 @azxle/request-crypto     （纯 ESM，无构建）
  src/utils/crypto/core/    envelope.js / hkdf.js / csprng.js / adapter.js / session.js
                            handshake.js（bootstrap+session 握手）/ interceptor.js（axios 拦截器）
  src/utils/crypto/providers/ webCrypto.js / forge.js
  tests/crypto/    内核测试
  tests/fixtures/crypto-vectors-v1.json  # 与 java 版逐字节一致（同 sha256）

starter/            io.azxle:request-crypto-spring-boot-starter  （依赖 java 内核）
  src/main/java/io/azxle/requestcrypto/starter/
    CryptoProperties.java           # ec.crypto.* 配置项
    CryptoAutoConfiguration.java    # 条件装配（含 RSA 密钥对与会话存储）
    web/            CryptoController / CryptoRequestFilter / CryptoResponseBodyAdvice / ErrorResponder
    store/          InMemoryCryptoSessionStore（默认）/ RedisCryptoSessionStore（骨架）
  src/main/resources/META-INF/spring/…AutoConfiguration.imports
```

## 测试

后端：

```
mvn -f java/pom.xml test
```

前端（Node ≥18）。依赖只有 node-forge 一项，`package.json` 已钉死 `1.4.4`（无传递依赖），`package-lock.json` 一并提交以锁定该版本。首次使用需先安装：

```
cd js && npm install
cd js && node --test tests/crypto/*.test.mjs
```

starter 模块的测试通过仓库自带脚本运行，传入测试类全名（需 JDK 17、本地 `.m2` 已含 Spring 6.2.x / Spring Boot 3.5.x，并先编好内核到 `java/target/classes`）：

```
cd starter && bash run-test.sh \
  io.azxle.requestcrypto.starter.web.CryptoControllerSessionTest \
  io.azxle.requestcrypto.starter.web.CryptoEndToEndTest \
  io.azxle.requestcrypto.starter.CryptoAutoConfigurationTest
```

运行前需将 `JAVA_HOME`（或 `JAVA_BIN`）指向 JDK 17。

## 范围

包含三部分：

- **java 内核**（`request-crypto-core`）：协议常量、密钥协商与派生、加解密原语、会话与 nonce 存储抽象（`CryptoSessionStore` 接口）。零框架依赖。
- **starter 接线层**（`request-crypto-spring-boot-starter`）：握手端点、请求解密 Filter、响应加密 Advice、`ec.crypto.*` 配置、内存会话存储（Redis 为骨架）。
- **js 前端**（`@azxle/request-crypto`）：加解密内核 + bootstrap/session 握手 client + axios 拦截器。

**不含**（均属集成方职责，本库有意不内置）：

- **Redis 会话存储的具体实现**：内核只约定 `CryptoSessionStore` 接口，starter 默认提供内存实现；`RedisCryptoSessionStore` 是待接入的骨架，需宿主按自身存储选型实现并覆盖该 Bean。
- **CORS、XSS 等 Web 安全策略**：由宿主应用统一处理，不在报文加密内核的职责边界内。

黄金向量中的路由与用户名均为占位示例，不指向任何真实业务。

### 接入自己的项目时

仓库里的示例值只是能被测试的占位假数据，落地请按下面几类替换为与你项目相关的内容：

- **接口路径**：AAD 由 `EC1|方向|METHOD|PATH|sessionId|ts|nonce` 拼成，路径参与运算。请把示例路由换成你的真实接口路径，并保证**前后端使用完全一致的 method 与 path**（大小写、前导斜杠、结尾斜杠都要一样），否则解密时 tag 校验必然失败。
- **请求白名单**：`ec.crypto.whitelist` 默认为占位路径，务必改为你实际不需要加解密的接口（如健康检查、静态资源、登录前的握手端点），避免把不该加密的路径也纳入。
- **黄金向量**：`vectors-v1.json` 仅用于跨端兼容性自测，不参与生产逻辑。若你改动了协议常量（magic、HKDF info、AAD 拼接顺序）或想换成自己的样例数据，**必须重新生成向量**，并保持 java 与 js 两份逐字节一致、两端测试同时重跑通过——只改一端会让互解断言失效而不易察觉。
- **其余配置**：`ec.crypto.*`（会话 TTL、时间戳容差、密钥来源等）按部署环境调整。生产环境请显式注入自己的 RSA 密钥对，不要让自动配置临时生成（那样重启即失效、多实例之间也不互通）。

### 前端接入（axios）

前端零框架依赖：**不把 axios 作为依赖**，而是把宿主的 axios 实例传进来挂拦截器。

```js
import {createCryptoAdapter} from '@azxle/request-crypto/core/adapter'
import {attachCryptoInterceptors} from '@azxle/request-crypto/core/interceptor'

const adapter = await createCryptoAdapter({provider: 'webcrypto'})  // 或 'forge'
attachCryptoInterceptors(axiosInstance, {adapter, baseUrl: ''})
```

拦截器会自动完成 bootstrap/session 握手、缓存会话并按 TTL 到期重建，请求体加密为信封、响应信封解密回业务对象。`/crypto/bootstrap` 与 `/crypto/session` 默认放行不加密，可用 `exclude` 覆盖。若需自行控制信封，可直接用 `establishSession`、`encryptRequestPayload`、`decryptResponseEnvelope`（响应走 `s2cKey` + `responseAad`，解出后直接 `JSON.parse`，与请求侧的 `{query, body}` 载荷格式不同）。

## License

Copyright 2026 azxle

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.
