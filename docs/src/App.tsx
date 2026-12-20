import { useEffect, useState } from "react";
import DefenseTimeline from "./components/DefenseTimeline";
import { Icon } from "./components/bits";

const repo = "https://github.com/jerry4130845-thebest/viruswise";
const releases = `${repo}/releases`;
const api = "https://api.github.com/repos/jerry4130845-thebest/viruswise/releases";
type Release = { tag: string; url: string; direct: boolean };
type Channel = Release | "loading" | "unavailable" | "none";

function parseRelease(raw: unknown, preview: boolean): Release | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as Record<string, unknown>;
  if (r.draft !== false || r.prerelease !== preview || typeof r.tag_name !== "string") return null;
  const match = /^v([0-9]+[.][0-9]+[.][0-9]+)(-preview)?$/.exec(r.tag_name);
  if (!match || Boolean(match[2]) !== preview) return null;
  const file = `viruswise_installer_v${match[1]}${preview ? "_preview" : ""}.exe`;
  const url = `${releases}/download/${r.tag_name}/${file}`;
  const direct = Array.isArray(r.assets) && r.assets.some(a => a?.name === file && a.browser_download_url === url);
  return { tag: r.tag_name, direct, url: direct ? url : `${releases}/tag/${r.tag_name}` };
}

function useChannel(preview: boolean): Channel {
  const [value, set] = useState<Channel>("loading");
  useEffect(() => {
    const controller = new AbortController();
    let active = true;
    const timeout = window.setTimeout(() => controller.abort(), 7000);
    async function load() {
      try {
        const response = await fetch(preview ? `${api}?per_page=50` : `${api}/latest`, {signal: controller.signal});
        if (!response.ok) throw new Error("Releases unavailable");
        const data: unknown = await response.json();
        if (!active) return;
        if (preview && Array.isArray(data)) {
          set(data.map(item => parseRelease(item, true)).find(Boolean) ?? "none");
        } else {
          set(parseRelease(data, preview) ?? "unavailable");
        }
      } catch {
        if (active) set("unavailable");
      } finally { window.clearTimeout(timeout); }
    }
    void load();
    return () => { active = false; window.clearTimeout(timeout); controller.abort(); };
  }, [preview]);
  return value;
}

function Brand() {
  return <a href="#top" className="brand" aria-label="VirusWise 首页">
    <svg width="34" height="36" viewBox="0 0 34 36" aria-hidden="true">
      <path d="M2 6 17 1l15 5v10q0 12-15 19Q2 28 2 16Z" fill="#08685e"/>
      <path d="m8 11 6 14 4-9 3 6 6-13" fill="none" stroke="#ecfff8" strokeWidth="3.1" strokeLinejoin="round"/>
    </svg>VirusWise</a>;
}

const features = [
  ["folder", "主动防御", "把桌面、文档或相册加入保护范围。符合条件的程序在短时间内批量删除或修改文件时，后台服务可先暂停它。"],
  ["globe", "网页与下载防护", "为 Chrome 或 Edge 配置扩展，下载完成后可交给桌面端检查。网址检查需另行开启，网址会提交给 Google 查询。"],
  ["list", "安全日志", "错过了右下角的通知？回到安全日志，查看新添的开机启动项、可疑文件活动和当时的处理结果。"],
] as const;

function Scan() {
  const [cloud, setCloud] = useState(false);
  return <section className="wrap scan" id="scan">
    <div><div className="eyebrow">02 / 文件扫描</div><h2>这个文件，<br/>需要上传吗？</h2>
      <p>只想在本机检查，选 ClamAV。想看看多家引擎的报告，可以用 VirusTotal。</p>
      <div className="switcher" role="group" aria-label="切换扫描说明">
        <button aria-pressed={!cloud} onClick={() => setCloud(false)}>本机扫描</button>
        <button aria-pressed={cloud} onClick={() => setCloud(true)}>云端查询</button>
      </div>
    </div>
    <div className="route" aria-live="polite">
      <div className="route-head"><Icon name={cloud ? "globe" : "monitor"}/><b>{cloud ? "VirusTotal" : "ClamAV"}</b><span>{cloud ? "需要网络" : "文件留在本机"}</span></div>
      <ol>{(cloud ? ["先计算文件指纹，不上传文件内容。", "使用你的 API 密钥查询已有报告。", "没有报告时，由你决定是否上传。请勿上传敏感文件。"] : ["准备引擎与病毒库，首次下载需要联网。", "选择单个文件、文件夹，或扫描本机固定磁盘。", "在电脑上完成扫描。发现威胁后，可手动隔离符合条件的文件。 "]).map(line => <li key={line}>{line}</li>)}</ol>
    </div>
  </section>;
}

function ReleaseRow({channel, preview = false}: {channel: Channel; preview?: boolean}) {
  const release = typeof channel === "object" ? channel : null;
  const note = channel === "loading" ? "正在读取版本…" : channel === "none" ? "最近未找到预览版" : "暂时无法读取版本";
  const label = release?.direct ? (preview ? "下载预览版" : "下载正式版") : release ? "查看此版本" : "查看发布列表";
  return <div className="release"><div><strong>{preview ? "预览版" : "正式版"}</strong>
    <span>{release?.tag ?? note}</span><p>{preview ? "尝试新功能，可能不稳定。" : "日常使用推荐 · Windows x64"}</p></div>
    <a className={preview ? "outline" : "primary"} href={release?.url ?? releases}><Icon name={release?.direct ? "download" : "external"}/>{label}</a>
  </div>;
}

const faq = [
  ["演示里的程序真的会被暂停吗？", "网页只演示流程。桌面端需要启动防御服务、设置受保护的目录或文件，并启用对应的暂停保护。只有身份可核实、符合授权范围且不在白名单中的程序才可能被暂停。暂停不能撤销已经发生的删除，请定期备份。"],
  ["为什么安装时 Windows 会提示未知发布者？", "当前安装包尚未进行受信任的代码签名。请核对下载来源、版本和发布记录；无法确认文件来源时请停止安装。无需关闭 Windows 安全功能。"],
  ["为什么需要管理员权限？", "安装和管理防御服务、执行部分扫描及隔离操作需要相应权限。以普通权限运行时，部分功能不可用。"],
  ["还有哪些实用工具？", "小工具页面提供垃圾清理、硬盘健康查看和 2345 系列软件卸载入口。卸载前可以先确认识别到的项目。"],
  ["软件免费吗？", "VirusWise 采用 GPL-3.0 许可证，源代码公开。第三方在线服务可能需要自己的密钥，并受各自的配额和隐私条款限制。"],
];

export default function App() {
  const stable = useChannel(false);
  const preview = useChannel(true);
  return <div id="top">
    <a className="skip" href="#main">跳到正文</a>
    <header><div className="wrap header-row"><Brand/>
      <nav aria-label="主要导航"><a href="#defense">主动防御</a><a href="#scan">病毒扫描</a><a href="#faq">常见问题</a><a href={repo}>GitHub <Icon name="external"/></a></nav>
      <a className="primary small" href="#download">获取 Windows 版 <Icon name="download"/></a>
    </div></header>
    <main id="main">
      <div className="wrap hero">
        <div className="lead">
          <div className="eyebrow"><span className="dot"/> WINDOWS · 免费开源</div>
          <h1>有程序在删文件？<br/><em>先暂停，再决定。</em></h1>
          <p>VirusWise 留意重要文件夹里的异常活动。开启保护后，遇到符合条件的批量删除或修改，它会先暂停程序，给你时间确认。</p>
          <div className="actions"><a href="#download" className="primary"><Icon name="download"/>下载 Windows 版</a><a className="text-link" href={repo}>查看源码 <Icon name="external"/></a></div>
          <div className="meta">{typeof stable === "object" ? `${stable.tag} 正式版` : "Windows x64"} <span>·</span> GPL-3.0 <span>·</span> <a href="#preview">体验预览版</a></div>
        </div>
        <DefenseTimeline/>
      </div>
      <section className="features" id="defense"><div className="wrap">
        <div className="eyebrow">01 / 日常防护</div><h2>从下载到运行，一路有迹可查。</h2>
        <div className="columns">{features.map(([icon, name, text]) => <article key={name}><Icon name={icon}/><h3>{name}</h3><p>{text}</p></article>)}</div>
        <div className="examples">
          <article>
            <div className="eyebrow">安装感知 · 预览版功能</div>
            <h3>刚才装了什么？</h3>
            <p>后台防御服务运行时，发现软件安装会发出提醒。你可以在安全日志里核对详情，安装过程不会因此中断。</p>
            <div className="example-toast"><b><Icon name="monitor"/> VirusWise · 安装感知</b><small>通知示例</small>
              <span>正在安装：Everything</span><span>安装程序：Everything-Setup.exe</span>
            </div>
          </article>
          <article>
            <div className="eyebrow">实用工具</div>
            <h3>顺手收拾一下电脑。</h3>
            <p>看看哪些文件可以清理，检查硬盘健康状况，或逐项核对并卸载不再需要的 2345 系列软件。</p>
            <ul className="tools"><li><Icon name="folder"/>垃圾清理</li><li><img src="images/octopus.png" width="25" height="25" alt=""/>2345 全家桶卸载</li><li><Icon name="cpu"/>硬盘健康</li></ul>
          </article>
        </div>
      </div></section>
      <Scan/>
      <section id="download"><div className="wrap downloads">
        <div><div className="eyebrow">03 / 获取程序</div><h2>下载 VirusWise</h2><p>安装包来自 GitHub Releases。不同版本提供的功能可能不同，请先查看发布说明。</p><a className="text-link" href={releases}>全部版本与更新记录 <Icon name="arrow"/></a></div>
        <div><ReleaseRow channel={stable}/><div id="preview"><ReleaseRow channel={preview} preview/></div></div>
      </div></section>
      <section className="wrap faq" id="faq"><div><div className="eyebrow">04 / 使用前</div><h2>常见问题</h2></div>
        <div>{faq.map(([q,a]) => <details key={q}><summary>{q}<Icon name="chevron"/></summary><p>{a}</p></details>)}</div>
      </section>
    </main>
    <footer><div className="wrap"><Brand/><a href={`${repo}/blob/main/README.zh-CN.md`}>使用说明</a><a href={`${repo}/issues`}>问题反馈</a><a href={`${repo}/blob/main/LICENSE`}>GPL-3.0</a><a href="#top">回到顶部 ↑</a></div></footer>
  </div>;
}
