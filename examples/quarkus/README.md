# Quarkus 验证实验室

独立的 Java 21 示例，直接从 Maven Central 引用 `org.geekcorelab:new-century-captcha:0.2.0`。网页由 Quarkus 提供，使用原生 JavaScript 和浏览器 Web Crypto，无需安装 Node.js。

![验证实验室页面](preview.png)

## 运行

在仓库根目录执行以下命令。需要 JDK 21、Maven 3.9 和支持 Web Crypto 的现代浏览器。

```sh
cd examples/quarkus
mvn clean verify
java -jar target/quarkus-app/quarkus-run.jar
```

访问 [本地验证实验室](http://127.0.0.1:8097/)。开发时也可在示例目录执行 `mvn quarkus:dev`。遇到端口冲突时使用 `java -Dquarkus.http.port=8098 -jar target/quarkus-app/quarkus-run.jar` 并改用对应端口。

**仅供本机测试。** 示例允许访问者模拟风险分、授权策略和签名程序。默认只监听回环地址，请勿直接对外部署。正式接入时，风险与权限由业务服务端决定，程序私钥由对应程序独立持有。参见[生产接入说明](../../docs/human-verification.md)。

## 试一试

每次更改参数后，点击“应用参数并出题”。手机上可通过“展开参数”打开设置。提交后查看结果，展开 JSON 获取原因码、身份分类和可用的评分信息。耗时仅统计验证请求的往返时间，浏览器计算 PoW 的耗时另计。

| 模式 | 可操作内容 |
| --- | --- |
| 人机识别与程序授权 | 拖动滑块或切换到签名程序。调整风险分、二次验证阈值及程序放行策略 |
| 自适应路由 | 风险分 0–30 出算术题，31–70 出旋转题，71–100 出滑块题 |
| 滑动拼图 | 调节位置容差和轨迹检查，按住箭头向右拖动 |
| 旋转对齐 | 调节角度容差，转动箭头使其朝上 |
| 算术验证码 | 调节难度并输入算式结果 |
| 代码抄写 | 随机或指定 12 种语言之一，原样输入含拼写错误的一行，再完成分级批量 PoW |
| 单题 PoW | 调整前导零位数，启动或取消浏览器计算 |
| 批量 PoW | 调整位数和子题数，观察计算进度与提交结果 |

### 验证程序授权

启动时示例为 `demo-agent` 生成临时 Ed25519 密钥对，仅授权 `export`。选择“人机识别与程序授权”，依次测试以下组合，每次出题后切换到“签名程序”并点击“测试程序授权”。

| 场景 | 允许已认证程序 | 预期结果 |
| --- | --- | --- |
| 导出 | 关闭 | 识别到程序并拒绝 |
| 导出 | 开启 | 识别到程序并放行 |
| 登录或注册 | 开启 | 该程序缺少对应场景权限，拒绝 |

### 可选的二次验证

若需要实际使用 Turnstile，在启动进程前通过环境变量设置 `TURNSTILE_SITE_KEY`、`TURNSTILE_SECRET` 和 `TURNSTILE_HOSTNAME`。主机名应与浏览器访问的主机和站点配置一致。仅当手动验证进入二次验证阶段时才加载外部组件。密钥不会返回给浏览器。未配置时，达到风险阈值或滑动评分处于需要复核的范围会返回 `USER_VERIFICATION_UNAVAILABLE`。该行为不会放行操作。

## 实现

- [Playground.java](src/main/java/org/geekcorelab/demo/Playground.java) 提供 `GET /api/config`、`POST /api/issue` 和 `POST /api/verify`。验证时按挑战 ID 取回签发时的策略和验证器，每个 ID 只接受一次提交。进程内最多保存 512 道待提交题，重启后清空。
- [app.js](src/main/resources/META-INF/resources/app.js) 渲染挑战、采集相对轨迹和输入时间戳，并处理二次验证。滑块使用背景原始坐标。
- [pow.js](src/main/resources/META-INF/resources/pow.js) 在 Web Worker 内计算单题或批量证明。为便于体验，代码抄写模式使用较轻的计算档位。完成工作量证明不能单独证明是真人。
- [PlaygroundTest.java](src/test/java/org/geekcorelab/demo/PlaygroundTest.java) 覆盖 REST 出题、策略与场景限制、重放、错误输入和风险路由边界。
