# VirusWise 网页防护（Chrome / Edge）

开启一次后，打开网页或跳转时自动查询 Google Safe Browsing v5。命中时工具栏图标显示红色 `!`，点击图标可查看说明；黄色 `?` 表示暂未检查。它不会关闭标签、拦截网页或向 VirusTotal 提交地址。

## 本地启用

1. 在自己的 Google Cloud 项目启用 [Safe Browsing API](https://developers.google.com/safe-browsing/reference/Appropriate.Usage)，创建密钥并将它限制为只调用 Safe Browsing API。该 API 仅供非商业用途。
2. 在 Chrome 打开 `chrome://extensions` 或在 Edge 打开 `edge://extensions`，开启开发人员模式，选择「加载已解压的扩展程序」，指向本目录。
3. 将扩展固定到工具栏。打开面板，填入密钥，勾选自动检查并保存。接下来的导航会开始检查；已打开、未发生导航的页面不会补查。

遇到黄色 `?` 时，点开扩展查看失败原因；也可以点「测试连接」，用已保存的 Key 向 Google 发送一个固定测试前缀，不发送当前网址。测试只发一次请求，不自动重试，不显示 Key。

密钥只保存在当前浏览器的扩展存储，可点「清除密钥」删除。对符合条件的公开 HTTP(S) 地址只发送哈希前缀，不发送原始地址；不读取页面正文或浏览历史。没有查到已知威胁，不表示页面一定安全。扩展不替代浏览器原有保护。
