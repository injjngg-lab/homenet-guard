//! 分步修复教程：给每条黄色/红色结论（以及少数可操作的灰色结论）配一份“照着做就行”的步骤。
//!
//! 设计要点：
//! - 全部数据内置在本文件（离线可用，运行时不联网）。
//! - 按 规则编号 + 网关品牌（小米 / TP-Link / 光猫 / 其他）+ 目标设备类型/厂商 选出最贴切的教程；
//!   步骤里的 `{upnp}` 等占位符按路由器品牌替换成“去哪里找这个开关”的描述，
//!   `@login`、`@pc_dns_auto` 等片段按品牌或本机操作系统展开成具体步骤。
//! - 诚实：菜单名称随固件版本变化，步骤只描述“找什么”，不保证像素级路径；
//!   所有教程都没有对照厂商官方文档逐条核实，因此 `verified = false`。
//! - 安全：绝不建议关闭防火墙、刷第三方/破解固件、索要或分享密码。

use crate::gateway::{detect_brand, Brand};
use crate::model::{Device, DeviceKind, Finding, Severity};
use serde::{Deserialize, Serialize};

/// 一份分步修复教程。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Guide {
    pub title: String,
    pub steps: Vec<GuideStep>,
    /// 适用范围，例如“小米/Redmi 路由器（MiWiFi 网页后台 …）”。
    pub applies_to: String,
    /// 教程来源与可信度说明。
    pub source_note: String,
    /// 是否已对照官方文档或真机核实。
    pub verified: bool,
}

/// 教程中的一步。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GuideStep {
    pub text: String,
    /// 补充说明 / 注意事项。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// 本机操作系统（决定电脑端步骤怎么写）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOs {
    Windows,
    MacOs,
    Other,
}

impl HostOs {
    pub fn current() -> Self {
        if cfg!(windows) {
            HostOs::Windows
        } else if cfg!(target_os = "macos") {
            HostOs::MacOs
        } else {
            HostOs::Other
        }
    }
    fn label(self) -> &'static str {
        match self {
            HostOs::Windows => "Windows",
            HostOs::MacOs => "macOS",
            HostOs::Other => "通用（Linux 等）",
        }
    }
}

/// 网关设备的“界面家族”：决定登录方式与菜单名称。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Xiaomi,
    TpLink,
    /// 运营商光猫（华为/中兴/烽火等），普通用户账号权限有限。
    Ont,
    Generic,
}

/// 选择教程所需的上下文。
#[derive(Debug, Clone)]
pub struct GuideCtx {
    /// 家里网关（或本条结论所指的路由器/光猫）的界面家族。
    pub router: Family,
    pub router_brand: Brand,
    /// 本条结论是否针对路由器/光猫本身（没有目标设备的结论也算）。
    pub on_gateway: bool,
    pub target_kind: Option<DeviceKind>,
    /// 目标设备的厂商/型号/主机名等文字（小写），用于匹配摄像头品牌。
    pub target_text: String,
    pub os: HostOs,
}

impl Default for GuideCtx {
    fn default() -> Self {
        GuideCtx {
            router: Family::Generic,
            router_brand: Brand::Other,
            on_gateway: true,
            target_kind: None,
            target_text: String::new(),
            os: HostOs::Other,
        }
    }
}

pub const SOURCE_NOTE: &str = "本教程根据各品牌常见界面和公开资料整理，没有逐条对照厂商最新官方文档核实；不同型号、不同固件版本的菜单名称可能不同。找不到对应选项时，可在管理页面里找相近的名称，或查看说明书、咨询官方客服。";

/// 灰色（未检测）但值得给出自查步骤的规则。
pub const GRAY_ACTIONABLE: &[&str] = &["GW-LOGIN", "IPV6-001", "WIFI-002"];

// ---------------------------------------------------------------------------
// 教程数据
// ---------------------------------------------------------------------------

type St = (&'static str, Option<&'static str>);

const fn s(t: &'static str) -> St {
    (t, None)
}
const fn n(t: &'static str, note: &'static str) -> St {
    (t, Some(note))
}

#[derive(Clone, Copy)]
enum Fam {
    /// 不限。
    Any,
    /// 结论针对路由器/光猫本身（任意品牌）。
    Gateway,
    /// 结论针对路由器/光猫本身，且属于指定家族。
    Is(Family),
}

struct Spec {
    rules: &'static [&'static str],
    fam: Fam,
    kinds: &'static [DeviceKind],
    vendors: &'static [&'static str],
    title: &'static str,
    applies_to: &'static str,
    steps: &'static [St],
}

const fn spec(
    rules: &'static [&'static str],
    fam: Fam,
    title: &'static str,
    applies_to: &'static str,
    steps: &'static [St],
) -> Spec {
    Spec {
        rules,
        fam,
        kinds: &[],
        vendors: &[],
        title,
        applies_to,
        steps,
    }
}

impl Spec {
    const fn kinds(mut self, k: &'static [DeviceKind]) -> Self {
        self.kinds = k;
        self
    }
    const fn vendors(mut self, v: &'static [&'static str]) -> Self {
        self.vendors = v;
        self
    }
}

const PRODUCT: &str = "{product}";
const DEVICE: &str = "家中的联网设备（摄像头、电视盒子、NAS、智能家居等）";
const CAMERA: &str = "网络摄像头（通用）";
const TVBOX: &str = "安卓电视 / 电视盒子 / 投影仪";
const COMPUTER: &str = "电脑 / NAS";
const THIS_PC: &str = "本机电脑";

const CAMERA_KINDS: &[DeviceKind] = &[DeviceKind::Camera];
const TV_KINDS: &[DeviceKind] = &[DeviceKind::Tv];
const PHONE_KINDS: &[DeviceKind] = &[DeviceKind::Phone];
const PC_KINDS: &[DeviceKind] = &[
    DeviceKind::Computer,
    DeviceKind::ThisComputer,
    DeviceKind::Nas,
];
const HIK: &[&str] = &["hikvision", "海康"];
const EZVIZ: &[&str] = &["ezviz", "萤石"];
const MI_CAM: &[&str] = &["xiaomi", "mijia", "小米", "chuangmi", "imilab"];

const ASK_CONFIRM_SUSP: St = s("先确认这个端口是不是你自己安装的软件打开的（例如 NAS 插件、下载工具、开发调试工具）。如果确认是，可以忽略本条；不认识或不确定，再按下面的步骤处理。");

static SPECS: &[Spec] = &[
    // ---------------- DNS ----------------
    spec(&["DNS-001"], Fam::Any, "把电脑的 DNS 改回正常", PRODUCT, &[
        s("看报告『技术细节』里列出的 DNS 地址，想一想家里有没有人专门搭过广告过滤（如 Pi-hole、AdGuard Home）或家长控制设备。如果有，而且就是这个地址，本条可以忽略。"),
        s("@login"),
        s("在 {dhcp} 里查看下发给设备的『DNS 服务器』（有的叫『首选 DNS』）。如果填了那个陌生地址，清空它或改为自动，保存。"),
        s("@pc_dns_auto"),
        s("在 {devices} 里找到那个地址对应的设备。不认识的话把它拉黑或断开，并修改 WiFi 密码。"),
        s("@retest"),
    ]),
    spec(&["DNS-002"], Fam::Any, "关闭运营商的 DNS 纠错，并改用可信 DNS", PRODUCT, &[
        s("“不存在的网址被带到导航或广告页”多数是运营商的『DNS 纠错』业务，先打客服要求关闭。"),
        s("@isp"),
        s("对客服说：“我家宽带访问不存在的网址时会跳到导航或广告页，请帮我关闭宽带账号上的『DNS 纠错 / 上网导航』业务。”"),
        s("@login"),
        s("在 {dns} 里，把 DNS 改成手动：首选 223.5.5.5，备用 119.29.29.29（阿里、腾讯的公共 DNS），保存。"),
        s("@browser_doh"),
        s("@retest"),
    ]),
    spec(&["DNS-002"], Fam::Is(Family::Ont), "关闭运营商的 DNS 纠错，并改用可信 DNS", PRODUCT, &[
        s("@isp"),
        s("对客服说：“我家宽带访问不存在的网址时会跳到导航或广告页，请帮我关闭宽带账号上的『DNS 纠错 / 上网导航』业务。”"),
        s("光猫的上网 DNS 由运营商下发，普通账号一般改不了。如果光猫后面还接了你自己的路由器，可以在路由器上把 DNS 改成手动 223.5.5.5 / 119.29.29.29。"),
        s("@pc_dns_public"),
        s("@browser_doh"),
        s("@retest"),
    ]),
    spec(&["DNS-003"], Fam::Any, "让 DNS 查询不再被拦截", PRODUCT, &[
        s("先想一想：你有没有在路由器里开过『家长控制』『广告过滤』『上网保护』之类的功能？这些功能会代答 DNS，属于正常现象。"),
        s("@login"),
        s("在路由器后台查看是否开着上述功能，或装了你不认识的『插件/应用』；不需要的就关闭或卸载。"),
        s("@browser_doh"),
        s("如果你没有开过这类功能，可能是运营商在拦截，可以打客服询问。"),
        s("@isp"),
        s("对客服说：“我家宽带的 DNS 查询被透明拦截了，请帮我确认原因并取消。”"),
        s("@retest"),
    ]),
    spec(&["DNS-004", "RT-DNS"], Fam::Any, "把被篡改的 DNS 改回可信地址", PRODUCT, &[
        s("问题解决之前，先别在这个网络上登录网银、支付等重要账号，可以暂时改用手机流量。"),
        s("@login"),
        s("在 {dns} 里查看 DNS：如果填了你不认识的地址，改成手动 223.5.5.5 / 119.29.29.29，或改为自动获取，保存。"),
        s("在 {dhcp} 里再检查一遍下发给设备的 DNS，清除不认识的地址。"),
        s("在 {pwd} 里把管理密码改成只有你知道的强密码（至少 12 位，字母和数字混合）。"),
        s("@pc_dns_public"),
        s("@browser_doh"),
        s("@retest"),
    ]),
    spec(&["DNS-004", "RT-DNS"], Fam::Is(Family::Ont), "把被篡改的 DNS 改回可信地址", PRODUCT, &[
        s("问题解决之前，先别在这个网络上登录网银、支付等重要账号，可以暂时改用手机流量。"),
        s("@login"),
        s("在『状态』或『网络信息』页面查看光猫拿到的 DNS 地址（普通账号一般只能看、不能改）。"),
        s("@isp"),
        s("对客服说：“我家宽带常用网站的 DNS 结果不对，疑似被篡改，请帮我检查光猫的 DNS 配置，恢复成你们的标准 DNS，并修改光猫的超级管理员密码。”"),
        s("如果光猫后面接了你自己的路由器，在路由器上把 DNS 改成手动 223.5.5.5 / 119.29.29.29。"),
        s("@pc_dns_public"),
        s("@browser_doh"),
        s("@retest"),
    ]),
    // ---------------- HTTPS / HTTP ----------------
    spec(&["TLS-001"], Fam::Any, "排查伪造的网站证书", PRODUCT, &[
        s("@pc_time"),
        s("用手机关掉 WiFi、只用流量，访问报告『技术细节』里提到的同一个网站。手机流量正常、家里 WiFi 不正常，说明问题出在家里网络。"),
        s("问题解决之前，不要在这个网络上登录网银、支付、邮箱等重要账号。"),
        s("@login"),
        s("检查 {dns} 和 {dhcp} 里的 DNS 是否被改成了陌生地址，改回自动或 223.5.5.5。"),
        s("在 {pwd} 里修改管理密码。如果怀疑路由器已被入侵，恢复出厂设置后升级固件（{upgrade}）。"),
        s("@retest"),
    ]),
    spec(&["TLS-002"], Fam::Any, "删除会解密 HTTPS 的可疑根证书", THIS_PC, &[
        s("先回忆：电脑上是否装了杀毒软件（如 360、火绒、卡巴斯基）、公司管理软件、抓包或加速器工具？如果报告里写了软件名称，这类软件为检查网页会安装自己的根证书。"),
        n("如果是你认识、信任的软件：可以在该软件设置里关闭『HTTPS 扫描 / 加密流量检查』，或保持现状。", "不认识的话继续做下面的步骤。"),
        s("打开系统的应用列表（Windows：『设置 → 应用』；Mac：『应用程序』文件夹），卸载你不认识、最近才出现的软件。先卸载软件，否则证书可能被它重新装上。"),
        s("@pc_rootcert"),
        s("用系统自带的安全软件（如 Windows 安全中心）或你信任的杀毒软件做一次全盘扫描。"),
        s("@retest"),
    ]),
    spec(&["HTTP-001", "HTTP-002"], Fam::Any, "处理网页被插广告/被跳转", PRODUCT, &[
        s("@evidence"),
        s("确认当时连的是家里的网络。如果是酒店、商场等需要网页登录的 WiFi，这一项可以忽略。"),
        s("访问网站时尽量用 https 开头的地址（浏览器地址栏有小锁图标），这类网页无法被插入内容。"),
        s("@login"),
        s("检查路由器后台有没有你没装过的『插件/应用/广告』功能，以及 {dns} 是否被改；发现就关闭或改回。"),
        s("@isp"),
        s("对客服说：“我家宽带访问普通网页时被插入了广告或被跳转，请帮我关闭宽带账号上的广告推送类业务，登记投诉，并告诉我工单号。”"),
        n("如果运营商处理后仍然存在、或不予处理，可以向工业和信息化部的电信用户申诉受理机构申诉。", "可拨打 12300，或在工业和信息化部官方网站查找“电信用户申诉”入口；具体受理方式以官方公布为准。一般需要先向运营商投诉并提供工单号。"),
        s("@retest"),
    ]),
    // ---------------- 局域网中间人 ----------------
    spec(&["ARP-001"], Fam::Any, "排查冒充路由器的设备", PRODUCT, &[
        s("先确认家里有没有无线中继器、WiFi 放大器或 Mesh 子路由。如果有，它们会让多个地址显示同一个硬件地址，本条通常可以忽略。"),
        s("记下报告『技术细节』里和路由器共用硬件地址的那个 IP 地址。"),
        s("@login"),
        s("在 {devices} 里找到这个 IP 对应的设备。不认识就把它拉黑/禁用；认识的话（比如家里的电脑），给那台设备做一次杀毒或恢复出厂。"),
        s("重启路由器，等 2 分钟后重新体检。"),
        s("如果还持续出现：在 {wifi} 里修改 WiFi 密码，让所有设备重新连接。"),
        s("@retest"),
    ]),
    spec(&["ARP-002"], Fam::Any, "确认路由器硬件地址为什么变了", PRODUCT, &[
        s("想一想最近是否换过路由器或光猫（包括运营商上门换光猫、路由器返修）。换过的话这一条是正常的，下次体检会以新地址为准。"),
        s("没有换过：记下报告『技术细节』里的新旧硬件地址，对照路由器背面贴纸上的 MAC 地址。"),
        s("@login"),
        s("在 {devices} 里检查是否有陌生设备，有的话拉黑/禁用。"),
        s("重启路由器后重新体检。如果仍然不同，修改 WiFi 密码（{wifi}），并考虑恢复出厂设置。"),
        s("@retest"),
    ]),
    spec(&["DHCP-001"], Fam::Any, "找出多出来的 DHCP 服务器", PRODUCT, &[
        s("看报告『技术细节』里列出的 DHCP 服务器地址：除了你家路由器，另外那个就是“多出来的”。"),
        s("@login"),
        s("在 {devices} 里查这个地址对应的是哪台设备。"),
        n("如果是家里另一台路由器（比如接在主路由器后面当扩展用）：登录这台路由器，把『上网方式/工作模式』改成『AP 模式』『有线中继』或『桥接模式』，或在它的 DHCP 设置里关闭『DHCP 服务器』。", "小米路由器一般在『常用设置 → 上网设置』里切换工作模式，TP-Link 一般在『路由设置』里找『工作模式』或『AP 模式』；以实际界面为准。"),
        s("如果不认识这台设备：直接拔掉它的网线或在路由器里拉黑，然后修改 WiFi 密码。"),
        s("电脑和手机断开 WiFi 再重新连接（或重启），重新获取正确的地址。"),
        s("@retest"),
    ]),
    spec(&["DHCP-002"], Fam::Any, "核对路由器的 DHCP 设置", PRODUCT, &[
        s("@login"),
        s("在 {dhcp} 里查看『网关』和『DNS』两项：网关应该是路由器自己的地址，DNS 应为自动或你信任的地址；不对就改回并保存。"),
        s("如果网络里还有第二台路由器，把它改成 AP/桥接模式（或关闭它的 DHCP 服务器）。"),
        s("重启路由器，电脑断开网络后重新连接。"),
        s("@retest"),
    ]),
    // ---------------- WiFi ----------------
    spec(&["WIFI-001"], Fam::Any, "把 WiFi 加密改为 WPA2/WPA3", PRODUCT, &[
        s("@login"),
        s("打开 {wifi}。"),
        n("把『加密方式/安全模式』改成『WPA2-PSK（AES）』，如果有『WPA2/WPA3 混合』或『WPA3』也可以选。不要选『无加密』『WEP』『WPA/WPA2 混合』或『TKIP』。", "家里有很老的设备（早年的打印机、电视等）连不上 WPA3 时，选 WPA2/WPA3 混合或 WPA2-AES 即可。"),
        s("同时设置一个强 WiFi 密码（至少 12 位），保存。路由器可能会重启无线。"),
        s("在手机、电脑上“忘记”这个网络，再用新设置重新连接。"),
        s("@retest"),
    ]),
    spec(&["WIFI-PW"], Fam::Any, "换一个更强的 WiFi 密码", PRODUCT, &[
        s("@login"),
        s("打开 {wifi}，找到『WiFi 密码 / 无线密码』。"),
        n("换成至少 12 位的新密码：几个不相关的词加数字，例如『xigua7-shubiao-28lan』这种格式（不要直接照抄）。", "不要用生日、手机号、门牌号、拼音全拼或 12345678 这类连续数字。"),
        s("保存后，家里的手机、电视、智能设备都要用新密码重新连接；智能家居设备一般要在各自的 App 里重新配网。"),
        s("来访客人可以用『访客网络』（如路由器支持），不要把主 WiFi 密码随手发到群聊里。"),
        s("@retest"),
    ]),
    spec(&["WIFI-002", "RT-WPS"], Fam::Any, "关闭 WPS 一键连接", PRODUCT, &[
        s("@login"),
        s("打开 {wps}。"),
        s("把『WPS』（部分路由器叫『QSS』或『一键连接』）关掉，保存。"),
        n("关掉后，新设备请用输入 WiFi 密码的方式连接。", "部分路由器网页里没有 WPS 开关（只有机身按键）。如果找不到开关、体检又一直提示开启，可升级固件或咨询厂商客服。"),
        s("@retest"),
    ]),
    spec(&["WIFI-003"], Fam::Any, "防范冒名的钓鱼热点", PRODUCT, &[
        s("先确认家里有没有另一台路由器、中继器或旧路由器在用同一个 WiFi 名字。如果有，把它的加密方式也改成 WPA2-AES，或者干脆关掉它。"),
        s("如果家里没有这样的设备，说明附近可能有人搭了冒名热点。手机、电脑不要连接名字相同但不要求密码的那个热点。"),
        s("@login"),
        s("在 {wifi} 里把你家 WiFi 改成一个独特的名字（不要包含姓名、门牌号），顺便换一个新密码。"),
        s("在手机和电脑上“忘记”旧的 WiFi 名字，再连接新名字，防止自动连上冒名热点。"),
        s("@retest"),
    ]),
    // ---------------- 路由器配置 ----------------
    spec(&["UPNP-001"], Fam::Any, "关闭 UPnP 或清理自动端口映射", PRODUCT, &[
        s("@login"),
        s("打开 {upnp}，先看列表里有哪些映射（会显示设备地址和端口）。"),
        s("如果家里没人玩需要联机的游戏机、也不用远程访问 NAS，直接把 UPnP 关掉，保存。"),
        n("确实需要 UPnP 的话：至少删除指向摄像头、NAS 或你不认识的地址的映射，并检查对应设备是否被感染。", "关掉 UPnP 后，个别游戏联机或下载软件可能变慢，属于正常现象；需要时可单独设置端口转发。"),
        s("重启路由器让设置生效。"),
        s("@retest"),
    ]),
    spec(&["UPNP-001"], Fam::Is(Family::Ont), "关闭光猫的 UPnP", PRODUCT, &[
        s("@login"),
        s("在 {upnp} 里查看并关闭 UPnP，保存。"),
        s("如果普通账号里找不到 UPnP 选项，请运营商处理。"),
        s("@isp"),
        s("对客服说：“请帮我关闭光猫的 UPnP 功能。”"),
        s("如果光猫后面还接了你自己的路由器，也在那台路由器里关闭 UPnP。"),
        s("@retest"),
    ]),
    spec(&["RT-FWD"], Fam::Any, "删除不认识的端口转发规则", PRODUCT, &[
        s("@login"),
        s("打开 {fwd}，逐条查看规则：外部端口、转发到的内网地址。"),
        n("删除你不认识、或者已经不需要的规则，尤其是指向摄像头、NAS 或 21/22/23/3389/5555 等端口的规则。", "如果规则是你为远程看监控、远程桌面设的：建议改用厂商官方 App 的远程访问，比把端口直接暴露在公网上更安全。"),
        s("保存后，在 {pwd} 里修改管理密码，防止规则被人再次添加。"),
        s("@retest"),
    ]),
    spec(&["RT-FWD"], Fam::Is(Family::Ont), "删除光猫上不认识的端口映射", PRODUCT, &[
        s("@login"),
        s("在 {fwd} 里查看并删除不认识的端口映射规则。"),
        s("如果找不到或删不掉，请运营商处理。"),
        s("@isp"),
        s("对客服说：“请帮我删除光猫上的全部端口映射规则，我没有设置过。”"),
        s("@retest"),
    ]),
    spec(&["RT-DMZ"], Fam::Any, "关闭 DMZ 主机", PRODUCT, &[
        s("@login"),
        s("打开 {dmz}。"),
        s("把『DMZ』开关关掉（或清空 DMZ 主机地址），保存。"),
        s("如果某台游戏机或服务器确实需要对外开放，改用只开放必要端口的『端口转发』，不要用 DMZ。"),
        s("@retest"),
    ]),
    spec(&["RT-DMZ"], Fam::Is(Family::Ont), "关闭光猫的 DMZ", PRODUCT, &[
        s("@login"),
        s("在 {dmz} 里关闭 DMZ，保存。"),
        s("找不到这个选项时，请运营商处理。"),
        s("@isp"),
        s("对客服说：“请帮我关闭光猫的 DMZ 功能。”"),
        s("@retest"),
    ]),
    spec(&["RT-WANMGMT"], Fam::Any, "关闭从外网管理路由器", PRODUCT, &[
        s("@login"),
        s("找到 {wanmgmt}。"),
        s("关闭『远程 WEB 管理』『外网访问』『WAN 口管理』以及外网 SSH/Telnet 等选项，保存。"),
        s("出门在外需要管理路由器时，用厂商官方 App 的远程管理即可，不需要打开网页的外网访问。"),
        s("在 {pwd} 里把管理密码改成强密码。"),
        s("@retest"),
    ]),
    spec(&["RT-WANMGMT"], Fam::Is(Family::Ont), "请运营商关闭光猫的外网管理", PRODUCT, &[
        s("@isp"),
        s("对客服说：“请帮我关闭光猫从外网访问管理页面的功能（包括外网 Web、Telnet、SSH），并确认超级管理员密码不是默认密码。”"),
        s("这个设置在普通用户账号里一般看不到，需要由运营商处理。"),
        s("@retest"),
    ]),
    spec(&["RT-TR069"], Fam::Any, "核实陌生的 TR-069 远程管理地址", PRODUCT, &[
        s("@evidence"),
        s("记下报告『技术细节』里的 ACS 地址。"),
        s("确认之前，不要在这个网络上登录网银、支付等重要账号。"),
        s("@isp"),
        s("对客服说：“我家光猫（或路由器）的 TR-069 远程管理地址是（报告里的地址），请确认这是不是你们的服务器。如果不是，请帮我恢复光猫并重新下发配置，最好更换一台光猫。”"),
        s("如果是自己买的路由器出现这种情况：恢复出厂设置并升级到官方最新固件（{upgrade}），然后设置新的管理密码。"),
        s("@retest"),
    ]),
    spec(&["RT-IPV6FW", "IPV6-001"], Fam::Any, "确认 IPv6 防火墙已开启", PRODUCT, &[
        s("@login"),
        s("打开 {ipv6}。"),
        n("确认『IPv6 防火墙』『IPv6 入站过滤』或『阻止外网主动访问』处于开启状态，保存。", "大部分路由器默认是开启的。"),
        n("找不到这个选项、家里也用不到 IPv6 的话，可以把 IPv6 功能关闭，大多数家庭上网不受影响。", "不要为了“提速”关闭任何防火墙。"),
        s("@retest"),
    ]),
    spec(&["RT-IPV6FW", "IPV6-001"], Fam::Is(Family::Ont), "确认光猫的 IPv6 防火墙已开启", PRODUCT, &[
        s("@login"),
        s("在 {ipv6} 里查看 IPv6 防火墙状态，如果能改就开启。"),
        s("看不到或改不了时，请运营商确认。"),
        s("@isp"),
        s("对客服说：“请帮我确认光猫的 IPv6 防火墙是开启的，只允许家里设备主动发起的连接。”"),
        s("如果光猫后面接了你自己的路由器，也在路由器上确认 IPv6 防火墙已开启。"),
        s("@retest"),
    ]),
    spec(&["RT-PW"], Fam::Any, "修改路由器的默认管理密码", PRODUCT, &[
        s("@login"),
        s("打开 {pwd}。"),
        n("设置一个新的管理密码：至少 12 位，字母和数字混合，不要和 WiFi 密码相同。", "可以写在纸上放在家里安全的地方，不要发到群聊或告诉外人。"),
        s("如果开着『远程管理 / 外网访问』，在 {wanmgmt} 里一并关掉。"),
        s("@retest"),
    ]),
    spec(&["RT-PW"], Fam::Is(Family::Xiaomi), "修改小米路由器的管理密码", PRODUCT, &[
        s("@login"),
        s("在 {pwd} 里修改管理密码。"),
        n("如果之前选择了『管理密码与 WiFi 密码相同』之类的选项，请取消，单独设置一个只有你知道的密码。", "具体选项名称以实际界面为准。"),
        s("在米家 App 里查看路由器是否被『共享』给了其他账号，移除不认识的账号。"),
        s("@retest"),
    ]),
    spec(&["RT-PW"], Fam::Is(Family::Ont), "修改光猫的默认密码", PRODUCT, &[
        s("@login"),
        s("在 {pwd} 里修改普通用户账号的密码。"),
        s("超级管理员密码普通用户改不了，请运营商处理。"),
        s("@isp"),
        s("对客服说：“我家光猫还在用公开的默认密码，请帮我修改超级管理员密码，并关闭外网管理和 telnet。”"),
        s("@retest"),
    ]),
    spec(&["GW-LOGIN"], Fam::Any, "路由器安全自查清单", PRODUCT, &[
        s("本条是自查清单：本软件没有登录你的路由器，下面几项需要你自己看一眼（或在本软件选项里填写管理密码后重新体检，由软件自动读取）。"),
        s("@login"),
        s("密码：在 {pwd} 确认管理密码不是 admin、123456 或贴纸上的初始密码。"),
        s("端口转发与 DMZ：在 {fwd} 和 {dmz} 里确认没有你不认识的规则。"),
        s("远程管理：在 {wanmgmt} 确认已关闭。"),
        s("DNS：在 {dns} 确认是『自动』或你信任的地址（如 223.5.5.5、119.29.29.29）。"),
        s("UPnP：在 {upnp} 确认不需要时已关闭。"),
    ]),
    spec(&["GW-LOGIN"], Fam::Is(Family::Ont), "光猫安全自查清单", PRODUCT, &[
        s("本条是自查清单：本软件没有登录你的光猫，下面几项需要你自己看一眼。"),
        s("@login"),
        s("普通账号能看到的项目逐一查看：{pwd}、{fwd}、{dmz}、{wps}，发现不认识的规则就删除或关闭。"),
        s("普通账号看不到的项目，请运营商确认。"),
        s("@isp"),
        s("可以这样说：“请帮我确认光猫的 telnet 和外网管理已关闭，超级管理员密码不是默认密码，TR-069 指向的是你们的服务器。”"),
        n("如果光猫后面接了你自己的路由器，也可以请客服把光猫改为『桥接模式』，由自己的路由器拨号上网，这样光猫上需要操心的设置会少很多。", "改桥接后要在路由器里填写宽带账号和密码（可向客服索要）；家里有 IPTV 的话要提前跟客服说明。"),
    ]),
    spec(&["GW-CVE"], Fam::Any, "升级固件，修补已知漏洞", PRODUCT, &[
        s("看报告『技术细节』里的漏洞编号和受影响版本，记下你的设备型号。"),
        s("@login"),
        s("在 {upgrade} 检查并升级到最新固件。升级过程中不要断电。"),
        s("只用后台的『在线升级』或厂商官网下载的固件，不要使用第三方修改版或“破解”固件。"),
        s("在 {wanmgmt} 关闭外网管理，在 {upnp} 关闭不需要的 UPnP。"),
        s("如果厂商已经停止更新这款设备（多年没有新固件），建议更换新的路由器。"),
        s("@retest"),
    ]),
    spec(&["GW-CVE"], Fam::Is(Family::Ont), "请运营商升级或更换光猫", PRODUCT, &[
        s("看报告『技术细节』里的漏洞编号，记下光猫型号（背面贴纸上有）。"),
        s("@isp"),
        s("对客服说：“我家光猫型号是（型号），固件有已公开的安全漏洞，请帮我远程升级光猫固件；如果没有新固件，请给我更换新光猫。”"),
        s("光猫固件由运营商推送，不要自己找固件刷机。"),
        s("@retest"),
    ]),
    // ---------------- 设备 ----------------
    spec(&["DEV-NEW"], Fam::Any, "确认新出现的设备", PRODUCT, &[
        s("打开报告『技术细节』，看看新设备的地址、硬件地址（MAC）和厂商。"),
        s("问问家里人最近是否买了新设备、换了手机，或有客人连过 WiFi。"),
        n("对照自己的手机：在手机『设置 → 关于手机』或 WLAN 详情里能看到本机的 WLAN MAC 地址。", "很多手机默认使用“随机 MAC 地址”，同一部手机隔一段时间连接可能显示为新设备，这种情况不必担心。"),
        s("@login"),
        s("在 {devices} 里找到不认识的设备，把它拉黑/禁用。"),
        s("在 {wifi} 里修改 WiFi 密码，并关闭 WPS（{wps}），防止它再连回来。"),
        s("@retest"),
    ]),
    // ---------------- 暴露面：telnet ----------------
    spec(&["EXP-TELNET"], Fam::Any, "关闭设备的 telnet", DEVICE, &[
        s("确认是哪台设备：看报告里的设备名称和地址。"),
        s("打开这台设备的 App 或管理页面，在『系统』『网络』或『安全』设置里找『Telnet』开关，关闭。"),
        s("升级到官方最新固件（一般在 App 的『设备设置 → 固件升级』里）。"),
        s("修改设备的登录密码，不要用默认密码。"),
        n("找不到开关、升级后仍开着：恢复出厂设置后再看；还不行就联系厂商客服，或者换掉它。", "暂时无法处理时，可以把它接到路由器的『访客网络』（如支持），和电脑、手机隔开。"),
        s("@retest"),
    ]),
    spec(&["EXP-TELNET"], Fam::Any, "关闭摄像头的 telnet", CAMERA, &[
        s("打开摄像头的手机 App（如萤石云视频、米家、海康互联等），进入这台摄像头的『设置』。"),
        s("在设置里找『固件升级 / 设备版本』，升级到最新版本。升级时不要断电。"),
        s("修改摄像头的设备密码（不要用 admin、123456 等默认密码）。"),
        n("升级后 telnet 仍然开着：用牙签长按机身『Reset』孔恢复出厂，然后在 App 里重新添加。", "很多便宜的无品牌摄像头厂商早已不再更新；无法关闭 telnet 的话，建议更换为有持续安全更新的品牌产品。"),
        s("@retest"),
    ])
    .kinds(CAMERA_KINDS),
    spec(&["EXP-TELNET"], Fam::Gateway, "关闭路由器的 telnet", PRODUCT, &[
        s("@login"),
        s("在后台的『系统』『安全』或『高级设置』里查找『Telnet』开关，关闭并保存。"),
        s("在 {upgrade} 升级到最新固件。"),
        s("在 {pwd} 修改管理密码。"),
        s("自己买的路由器一般不会开着 telnet。找不到开关的话，可能是固件问题或已被入侵，建议恢复出厂设置后重新设置并升级固件。"),
        s("@retest"),
    ]),
    spec(&["EXP-TELNET"], Fam::Is(Family::Ont), "请运营商关闭光猫的 telnet", PRODUCT, &[
        s("@isp"),
        s("对客服说：“我家光猫的 telnet 远程登录是开着的，有安全风险，请帮我远程关闭光猫的 telnet 服务，并修改超级管理员密码。”"),
        s("不要自己去网上找光猫的“超级密码”或破解工具来关 telnet：既有风险，也可能违反运营商的使用协议。"),
        s("客服处理完成后（一般会远程下发配置），重新体检确认。"),
    ]),
    // ---------------- 暴露面：摄像头 RTSP ----------------
    spec(&["EXP-RTSP"], Fam::Any, "给摄像头视频流加上密码", CAMERA, &[
        s("打开这台摄像头的手机 App 或网页管理页面，进入设备设置。"),
        s("找到『RTSP』『ONVIF』『本地视频流』或『局域网直播』相关选项：用不到就关闭；需要的话打开『认证 / 密码』。"),
        s("修改摄像头的设备密码（至少 8 位，字母加数字）。"),
        s("升级摄像头到最新固件。"),
        s("@login"),
        s("确认 {upnp} 和 {fwd} 里没有把摄像头的 554 端口映射到外网。"),
        s("@retest"),
    ]),
    spec(&["EXP-RTSP"], Fam::Any, "给海康摄像头开启 RTSP 认证", "海康威视摄像头（网页管理界面 / 海康互联 App）", &[
        s("用电脑浏览器打开这台摄像头的地址（报告里的 IP），用设备的管理员账号登录。"),
        n("在『配置 → 系统 → 安全 → 认证』里，把『RTSP 认证』设为『digest』（不要选『无』），保存。", "不同型号和固件版本的菜单位置可能略有不同；只用手机 App 管理的机型，可在 App 的设备设置里查找相关选项。"),
        s("在『配置 → 系统 → 用户管理』里修改 admin 密码。"),
        s("在『配置 → 系统 → 系统维护』里升级到官方最新固件（固件只从海康官方渠道获取）。"),
        s("如果不需要用第三方软件看画面，在『配置 → 网络 → 高级配置 → 集成协议』里关闭 ONVIF 等用不到的选项。"),
        s("@retest"),
    ])
    .kinds(CAMERA_KINDS)
    .vendors(HIK),
    spec(&["EXP-RTSP"], Fam::Any, "给萤石摄像头开启视频加密", "萤石摄像头（萤石云视频 App）", &[
        s("打开手机上的『萤石云视频』App，进入这台摄像头 → 右上角『设置』。"),
        n("打开『视频加密』（需要输入机身标签上的 6 位验证码）。", "视频加密后，看画面需要验证码，局域网里的其他人也无法直接观看。"),
        s("在设置里检查『设备版本 / 固件升级』，升级到最新版本。"),
        s("如果设置里有『RTSP』『局域网直播』等选项且你用不到，把它关掉。"),
        s("@retest"),
    ])
    .kinds(CAMERA_KINDS)
    .vendors(EZVIZ),
    spec(&["EXP-RTSP"], Fam::Any, "处理小米摄像机的无密码视频流", "小米/米家摄像机（米家 App）", &[
        s("打开『米家』App，进入这台摄像机 → 右上角『…』→『设置』。"),
        s("在『固件升级』里升级到最新版本。"),
        n("小米/米家摄像机的官方固件一般不会对局域网开放无密码的视频流。如果这台摄像机刷过网上的第三方固件（为了接入 NAS、录像机等），请恢复为官方固件。", "不建议使用第三方修改固件，它们常带有无密码的 RTSP、telnet 等入口。"),
        s("仍然存在的话：长按机身复位键恢复出厂，在米家 App 里重新添加。"),
        s("@retest"),
    ])
    .kinds(CAMERA_KINDS)
    .vendors(MI_CAM),
    // ---------------- 暴露面：ADB ----------------
    spec(&["EXP-ADB"], Fam::Any, "关闭安卓调试接口（ADB）", DEVICE, &[
        s("确认是哪台设备（多数是电视盒子、智能电视、投影仪或安卓平板）。"),
        s("在这台设备上打开『设置』，找到『开发者选项』（有时在『系统』『更多设置』或『关于』附近）。"),
        s("关闭『USB 调试』『网络调试 / ADB 调试 / 无线调试』，再把『开发者选项』总开关关闭。"),
        n("设置里找不到『开发者选项』、体检却仍然提示：说明可能是厂商出厂就开着的。可以先升级系统，再恢复出厂设置；仍然不行就联系厂商。", "不要为了找这个选项去刷第三方系统或安装“破解”工具。"),
        s("检查设备上有没有你没装过的应用，有的话卸载。"),
        s("@retest"),
    ]),
    spec(&["EXP-ADB"], Fam::Any, "关闭电视/盒子的调试接口（ADB）", TVBOX, &[
        s("用遥控器打开电视或盒子的『设置』。"),
        n("找到『开发者选项』（常见位置：『系统』『通用』『关于本机』附近）。", "有些设备要在『关于』里连续点击『版本号』多次才会显示开发者选项；平时看不到它的话，ADB 多半是厂商出厂就开着的。"),
        s("把『USB 调试』『ADB 调试』『网络调试』都关闭，再关闭『开发者选项』总开关，然后重启设备。"),
        s("在『应用管理』里卸载不认识的应用，以后只从官方应用商店安装软件。"),
        s("上面都做了还在提示：恢复出厂设置并升级系统。来路不明、预装了“破解”影视软件的盒子，建议停用。"),
        s("@retest"),
    ])
    .kinds(TV_KINDS),
    spec(&["EXP-ADB"], Fam::Any, "关闭手机/平板的无线调试", "安卓手机 / 平板", &[
        s("在手机『设置』里找到『开发者选项』（一般在『系统』或『更多设置』里）。"),
        s("关闭『无线调试』和『USB 调试』，再关闭『开发者选项』总开关。"),
        s("在应用列表里卸载你不认识的应用。"),
        s("@retest"),
    ])
    .kinds(PHONE_KINDS),
    // ---------------- 设备已被感染（后门命令行 / 可疑端口） ----------------
    spec(&["EXP-SHELL", "EXP-SUSP"], Fam::Any, "设备疑似被入侵：清除并恢复", DEVICE, &[
        s("@evidence"),
        s("立刻断开这台设备的网络：拔掉网线，或在设备上关闭 WiFi；实在不行就先拔掉电源。"),
        s("恢复出厂设置（一般在设备设置里，或长按机身的 Reset 复位孔）。"),
        n("只通过官方 App 或厂商官网升级到最新固件。", "不要使用来路不明的“破解版”“增强版”固件。"),
        s("修改这台设备的密码，以及它绑定的 App 账号密码；它连过 WiFi 的话，顺便修改 WiFi 密码。"),
        s("重新联网后再体检一次。问题再次出现，说明设备本身不可信，建议停用或更换。"),
    ]),
    spec(&["EXP-SHELL", "EXP-SUSP"], Fam::Gateway, "路由器疑似被入侵：清除并恢复", PRODUCT, &[
        s("@evidence"),
        s("拔掉从光猫（或墙上网口）接到路由器的那根网线，让路由器暂时断开外网。"),
        s("@router_reset"),
        s("登录后台，在 {upgrade} 升级到官方最新固件（不要用第三方固件）。"),
        s("设置新的管理密码（{pwd}）和新的 WiFi 密码（{wifi}），检查 {fwd}、{dmz} 和 {wanmgmt}，确认没有陌生规则、外网管理已关闭。"),
        s("插回网线，重新体检。问题再次出现的话，建议更换路由器。"),
    ]),
    spec(&["EXP-SHELL", "EXP-SUSP"], Fam::Is(Family::Ont), "光猫疑似被入侵：请运营商处理", PRODUCT, &[
        s("@evidence"),
        s("@router_reset"),
        s("运营商处理完成后，修改光猫普通账号密码，并让客服确认 telnet 和外网管理已关闭。"),
        s("@retest"),
    ]),
    spec(&["EXP-SHELL", "EXP-SUSP"], Fam::Any, "摄像头疑似被入侵：清除并恢复", CAMERA, &[
        s("@evidence"),
        n("拔掉摄像头的电源（或网线），让它离线。", "摄像头可能对着家里的私密区域，处理好之前先保持断电。"),
        s("通电后用牙签长按机身『Reset』复位孔，直到听到提示音或指示灯变化，恢复出厂设置。"),
        s("在官方 App 里重新添加，并立即在设置里升级到最新固件。"),
        s("设置新的设备密码；如有『视频加密』选项就打开。"),
        s("重新体检。问题仍在的话，说明这台摄像头不可信，建议更换为有持续安全更新的品牌产品。"),
    ])
    .kinds(CAMERA_KINDS),
    spec(&["EXP-SHELL", "EXP-SUSP"], Fam::Any, "电视盒子疑似被入侵：清除并恢复", TVBOX, &[
        s("@evidence"),
        s("拔掉电视盒子的网线，或在设置里断开 WiFi。"),
        s("在『设置』里选择『恢复出厂设置』（有的叫『系统恢复』『重置』）。"),
        s("恢复后先升级系统，再只从官方应用商店安装需要的应用。"),
        s("重新体检。预装了“破解”影视软件、来路不明的盒子，建议直接停用。"),
    ])
    .kinds(TV_KINDS),
    spec(&["EXP-SHELL", "EXP-SUSP"], Fam::Any, "电脑/NAS 疑似被入侵：排查与清除", COMPUTER, &[
        s("@evidence"),
        s("先把这台设备断网（拔网线或关闭 WiFi）。"),
        s("用系统自带的安全软件（如 Windows 安全中心）或你信任的杀毒软件做一次全盘扫描，处理发现的威胁。"),
        s("检查最近安装的软件和开机自启动项，卸载不认识的。"),
        s("用另一台干净的设备（比如手机）修改重要账号的密码：邮箱、网银、支付、社交账号。"),
        s("仍然发现可疑端口的话，备份重要文件后重装系统；NAS 请升级到厂商最新系统，并检查已安装的套件/插件。"),
        s("@retest"),
    ])
    .kinds(PC_KINDS),
    // ---------------- 其他暴露服务 ----------------
    spec(&["EXP-DOCKER"], Fam::Any, "关闭无认证的 Docker 管理接口", COMPUTER, &[
        s("这一项通常出现在 NAS 或家里的电脑/服务器上。如果你不熟悉 Docker，请找懂电脑的家人或朋友按下面的步骤处理。"),
        s("@login"),
        s("在 {fwd} 和 {upnp} 中删除指向这台设备 2375/2376 端口的规则。"),
        n("关闭 Docker 的网络管理接口：在 NAS 的 Docker 设置里关闭『远程 API / TCP 访问』；Linux 上删除 /etc/docker/daemon.json 或服务启动参数里的 tcp://0.0.0.0:2375，然后重启 Docker 服务。", "确实需要远程管理时，必须启用 TLS 证书认证，不要不加认证直接开放。"),
        s("检查有没有你没创建过的容器（尤其是挖矿类），删除它们，并修改这台设备的登录密码。"),
        s("@retest"),
    ]),
    spec(&["EXP-UNAUTH"], Fam::Any, "给无密码的服务加上密码", DEVICE, &[
        s("看报告里是哪台设备、哪个服务（如 MQTT、Redis）。这通常是智能家居网关、Home Assistant、NAS 或自己搭建的服务。"),
        s("打开该服务或其所在系统的设置，为它设置用户名和密码（例如 Home Assistant 的 MQTT 加载项、NAS 的套件设置）。"),
        n("如果只有这台设备自己的程序在用它，把监听地址改成 127.0.0.1（只允许本机访问）。", "不熟悉的话请找懂电脑的家人帮忙；只把端口改个号码并不安全。"),
        s("@login"),
        s("确认 {fwd} 和 {upnp} 里没有把这个端口映射到外网。"),
        s("@retest"),
    ]),
    spec(&["EXP-FTP"], Fam::Any, "关闭不加密的 FTP", DEVICE, &[
        s("看报告里是哪台设备开着 FTP（常见于 NAS、带 USB 口的路由器或电脑）。"),
        s("打开这台设备的设置，在『文件服务』『文件共享』或『USB 应用』里关闭『FTP』。"),
        s("家里共享文件改用 SMB（共享文件夹）；需要远程传文件改用 SFTP 或厂商官方 App。"),
        s("@retest"),
    ]),
    spec(&["EXP-FTP"], Fam::Gateway, "关闭路由器的 FTP 共享", PRODUCT, &[
        s("@login"),
        n("在后台的『USB 应用』『存储共享』或『文件共享』里关闭『FTP 服务器』，保存。", "TP-Link 一般在『应用管理』里的 USB/文件共享相关页面；小米一般在存储或文件共享相关页面；以实际界面为准。"),
        s("家里共享文件改用 SMB（共享文件夹）即可。"),
        s("@retest"),
    ]),
    spec(&["EXP-VNC"], Fam::Any, "关闭或加固 VNC 远程桌面", DEVICE, &[
        s("确认是哪台设备开着 VNC 远程桌面，是不是你或家人为了远程协助装的。"),
        s("不需要的话：在该设备上关闭 VNC 服务，或卸载 VNC 软件（如 RealVNC、TightVNC）。"),
        s("需要保留的话：设置一个强密码，并登录路由器确认 {fwd}、{upnp} 里没有把它映射到外网。"),
        s("远程协助可以改用正规的远程协助软件，用完即关。"),
        s("@retest"),
    ]),
    spec(&["EXP-KNOWN"], Fam::Any, "升级固件，关闭曾被攻击的服务", DEVICE, &[
        s("看报告里是哪台设备、哪个端口，以及端口说明。"),
        s("打开设备的 App 或管理页面，升级到官方最新固件。"),
        s("在设备设置里关闭用不到的功能（如 UPnP、调试服务、P2P 远程访问）。"),
        s("修改设备密码，不要用默认密码。"),
        n("厂商已停止更新的老设备，建议更换。", "暂时不能换的，可以放进路由器的访客网络，与电脑、手机隔开。"),
        s("@retest"),
    ]),
    spec(&["EXP-KNOWN"], Fam::Gateway, "升级路由器固件，关闭曾被攻击的服务", PRODUCT, &[
        s("@login"),
        s("在 {upgrade} 升级到官方最新固件。"),
        s("在 {upnp} 关闭不需要的 UPnP，在 {wanmgmt} 关闭外网管理。"),
        s("在 {pwd} 修改管理密码。"),
        s("如果厂商多年没有新固件，建议更换路由器。"),
        s("@retest"),
    ]),
    spec(&["EXP-KNOWN"], Fam::Is(Family::Ont), "请运营商升级光猫固件", PRODUCT, &[
        s("@isp"),
        s("对客服说：“我家光猫开着一个曾被僵尸网络利用的端口（报告里的端口号），请帮我升级光猫固件或关闭相关服务；如果光猫型号太老，请帮我更换新光猫。”"),
        s("@retest"),
    ]),
];

// ---------------------------------------------------------------------------
// 品牌相关的“去哪里找”与片段
// ---------------------------------------------------------------------------

fn where_(f: Family, key: &str) -> Option<&'static str> {
    use Family::*;
    Some(match (f, key) {
        (Xiaomi, "upnp") => "『高级设置』→『UPnP』",
        (Xiaomi, "fwd") => "『高级设置』→『端口转发』",
        (Xiaomi, "dmz") => "『高级设置』→『DMZ』（部分型号在『端口转发』页面里）",
        (Xiaomi, "wanmgmt") => "『高级设置』里与『远程管理』『外网访问』有关的开关（小米路由器一般通过米家 / 小米WiFi App 远程管理）",
        (Xiaomi, "ipv6") => "『高级设置』→『IPv6』（部分型号在『上网设置』里）",
        (Xiaomi, "dns") => "『常用设置』→『上网设置』里的『DNS』",
        (Xiaomi, "dhcp") => "『常用设置』→『局域网设置』里的『DHCP 服务』",
        (Xiaomi, "wps") => "『常用设置』→『WiFi 设置』里的 WPS 相关选项（部分型号只有机身按键）",
        (Xiaomi, "wifi") => "『常用设置』→『WiFi 设置』（App 里是『WiFi 设置』）",
        (Xiaomi, "pwd") => "『常用设置』→『系统状态』里的『修改管理密码』（App 里在路由器设置中）",
        (Xiaomi, "upgrade") => "『常用设置』→『系统状态』→『系统升级』（或米家 / 小米WiFi App 里的『系统升级』）",
        (Xiaomi, "reset") => "『常用设置』→『系统状态』→『恢复出厂设置』",
        (Xiaomi, "devices") => "首页的『终端设备』列表（App 里是『设备管理』），可把陌生设备『加入黑名单』",

        (TpLink, "upnp") => "『应用管理』→『UPnP 设置』（旧版界面在『转发规则』→『UPnP 设置』）",
        (TpLink, "fwd") => "『应用管理』→『虚拟服务器』（旧版界面在『转发规则』→『虚拟服务器』）",
        (TpLink, "dmz") => "『应用管理』→『DMZ 主机』（旧版界面在『转发规则』→『DMZ 主机』）",
        (TpLink, "wanmgmt") => "『路由设置』或『系统工具』里的『远程 WEB 管理 / 远程管理』",
        (TpLink, "ipv6") => "『路由设置』→『IPv6 设置』里的防火墙相关选项",
        (TpLink, "dns") => "『路由设置』→『上网设置』里的『DNS 服务器』（可能要点『高级设置』展开）",
        (TpLink, "dhcp") => "『路由设置』→『DHCP 服务器』",
        (TpLink, "wps") => "『路由设置』→『无线设置』里的『WPS』（部分老型号叫『QSS 安全设置』）",
        (TpLink, "wifi") => "『路由设置』→『无线设置』（首页通常也能直接改 WiFi 名称和密码）",
        (TpLink, "pwd") => "『路由设置』→『修改管理员密码』",
        (TpLink, "upgrade") => "『路由设置』→『软件升级』（在线升级）",
        (TpLink, "reset") => "『路由设置』→『重启和恢复出厂』",
        (TpLink, "devices") => "首页的『设备管理』，可对陌生设备点『禁用』",

        (Ont, "upnp") => "『应用』或『网络』菜单里的『UPnP』（普通账号可能看不到）",
        (Ont, "fwd") => "『应用』→『高级 NAT』/『端口映射』/『虚拟主机』（普通账号可能看不到）",
        (Ont, "dmz") => "『应用』→『高级 NAT』里的『DMZ』（普通账号可能看不到）",
        (Ont, "wanmgmt") => "外网管理相关设置（光猫普通账号一般看不到，需运营商处理）",
        (Ont, "ipv6") => "『网络』或『安全』菜单里的 IPv6 防火墙相关选项（普通账号多数只能查看）",
        (Ont, "dns") => "『状态』里的上网连接信息（光猫的上网 DNS 由运营商下发，普通账号多数不能修改）",
        (Ont, "dhcp") => "『网络』→『LAN 侧地址配置』或『DHCP 服务器』",
        (Ont, "wps") => "『网络』→『WLAN 配置』里的『WPS』",
        (Ont, "wifi") => "『网络』→『WLAN 配置』或『无线设置』（运营商定制界面名称可能不同）",
        (Ont, "pwd") => "『管理』→『用户管理 / 账户管理』（只能改普通账号密码）",
        (Ont, "upgrade") => "运营商远程推送的固件升级（光猫普通用户不能自行升级，可打客服要求）",
        (Ont, "reset") => "运营商客服（光猫不建议自己恢复出厂）",
        (Ont, "devices") => "『状态』→『用户侧信息』/『局域网设备』（多数只能查看）",

        (Generic, "upnp") => "『高级设置』『网络设置』或『应用』里的『UPnP』开关",
        (Generic, "fwd") => "『高级设置』或『应用』里的『端口转发 / 虚拟服务器 / 端口映射』",
        (Generic, "dmz") => "『高级设置』或『应用』里的『DMZ 主机』",
        (Generic, "wanmgmt") => "『系统管理』『安全设置』或『高级设置』里的『远程管理 / 外网访问 / WAN 口管理』",
        (Generic, "ipv6") => "『IPv6 设置』或『安全 / 防火墙』里的 IPv6 防火墙选项",
        (Generic, "dns") => "『上网设置 / 外网设置 / WAN 设置』里的『DNS』",
        (Generic, "dhcp") => "『局域网设置 / LAN 设置』里的『DHCP 服务器』",
        (Generic, "wps") => "『无线设置』里的『WPS』（或『QSS』『一键连接』）",
        (Generic, "wifi") => "『无线设置』或『WiFi 设置』",
        (Generic, "pwd") => "『系统管理 / 系统工具』里的『修改管理密码』",
        (Generic, "upgrade") => "『系统管理 / 系统工具』里的『固件升级 / 软件升级』",
        (Generic, "reset") => "『系统管理 / 系统工具』里的『恢复出厂设置』",
        (Generic, "devices") => "『终端设备 / 设备管理 / DHCP 客户端列表』",
        _ => return None,
    })
}

fn product(ctx: &GuideCtx) -> String {
    match ctx.router {
        Family::Xiaomi => {
            "小米/Redmi 路由器（MiWiFi 网页后台 192.168.31.1，或米家 App / 小米WiFi App）".into()
        }
        Family::TpLink => "TP-Link 路由器（tplogin.cn 网页后台，或 TP-LINK App）".into(),
        Family::Ont => format!(
            "{}光猫（192.168.1.1 普通用户页面）",
            match ctx.router_brand {
                Brand::Huawei | Brand::Zte | Brand::Fiberhome => ctx.router_brand.label(),
                _ => "运营商",
            }
        ),
        Family::Generic => match ctx.router_brand {
            Brand::Other => "大多数家用路由器（网页管理后台）".into(),
            b => format!("{}路由器（网页管理后台）", b.label()),
        },
    }
}

const ISP: St = n(
    "拨打你家宽带运营商的客服电话：中国电信 10000、中国移动 10086、中国联通 10010，说明是宽带/光猫问题，转人工服务。",
    "记下客服给的工单号；可以把本软件导出的报告作为证据。",
);

/// 片段展开。返回 None 表示不是已知片段。第二个返回值表示是否用到了操作系统相关步骤。
fn snippet(id: &str, ctx: &GuideCtx) -> Option<(Vec<St>, bool)> {
    let os = ctx.os;
    let v: Vec<St> = match id {
        "@login" => vec![match ctx.router {
            Family::Xiaomi => n("在连着家里网络的电脑或手机浏览器里打开 192.168.31.1（也可以输入 miwifi.com），输入管理密码登录。也可以用手机上的『米家』App 或『小米WiFi』App 进入路由器页面。", "管理密码是第一次设置路由器时你自己设的，很多人设成了和 WiFi 密码一样。实在想不起来，只能恢复出厂设置后重新设置。"),
            Family::TpLink => n("在连着家里网络的电脑或手机浏览器里打开 tplogin.cn（打不开就试 192.168.1.1 或 192.168.0.1），输入管理员密码登录。也可以用手机上的『TP-LINK』App。", "TP-Link 新款路由器第一次使用时要求你自己设管理员密码，没有统一的默认密码；忘记了只能恢复出厂设置。"),
            Family::Ont => n("在连着家里网络的电脑或手机浏览器里打开 192.168.1.1，用光猫背面贴纸上印的『用户名』和『密码』登录（常见账号为 useradmin 或 user）。", "这是光猫的普通用户账号，能改的设置很少，很多选项被运营商锁定。找不到对应选项时就打运营商客服电话处理，不要去网上找“超级密码”或破解方法。"),
            Family::Generic => n("在连着家里网络的电脑或手机浏览器里输入路由器的管理地址（看路由器底部贴纸，常见为 192.168.1.1、192.168.0.1、192.168.3.1 或 192.168.31.1），用管理密码登录。", "管理密码不一定是 WiFi 密码。忘记了可以看贴纸上的初始密码；仍然登不进，只能按住复位孔恢复出厂设置后重新设置（会清空所有设置）。"),
        }],
        "@isp" => vec![ISP],
        "@evidence" => vec![s("先在本软件里点『导出报告』，把这份体检报告保存到电脑上留作证据。后面的操作可能会清除设备上的痕迹。")],
        "@retest" => vec![s("全部改完后，重新运行一次体检，确认这一项不再出现。")],
        "@browser_doh" => vec![
            s("在浏览器里开启『安全 DNS』，这样即使网络里有人篡改 DNS，浏览器也不受影响。"),
            s("Edge 浏览器：打开『设置』→『隐私、搜索和服务』，在『安全性』部分打开『使用安全的 DNS』，选择『选择服务提供商』，填入 https://dns.alidns.com/dns-query。"),
            s("Chrome 浏览器：打开『设置』→『隐私和安全』→『安全』，打开『使用安全 DNS』，选择『自定义』并填入 https://dns.alidns.com/dns-query（或 https://doh.pub/dns-query）。"),
            n("360、QQ 等其他浏览器：在设置页面的搜索框里输入“DNS”，查找类似的『安全 DNS』选项。", "不同浏览器、不同版本的位置差别较大，菜单名称也可能变化；找不到就使用 Edge 或 Chrome。"),
        ],
        "@router_reset" => match ctx.router {
            Family::Xiaomi => vec![
                s("在后台 {reset}，或在路由器通电时用牙签按住机身『Reset』小孔约 5–10 秒，指示灯变化后松开。"),
                n("恢复后用米家 App / 小米WiFi App 或浏览器重新设置：换一个新的 WiFi 密码和管理密码。", "如果路由器是自己拨号上网的，先准备好宽带账号和密码（可打运营商客服查询）。"),
            ],
            Family::TpLink => vec![
                s("在后台 {reset}，或在路由器通电时用牙签按住机身『Reset』小孔约 5–10 秒（直到指示灯全亮或闪烁）后松开。"),
                n("恢复后打开 tplogin.cn 重新设置：自己设一个新的管理员密码，WiFi 也换新密码。", "如果路由器是自己拨号上网的，先准备好宽带账号和密码（可打运营商客服查询）。"),
            ],
            Family::Ont => vec![
                s("光猫不要自己按复位孔恢复出厂：可能导致断网，需要运营商重新下发宽带配置。"),
                ISP,
                s("对客服说：“我家光猫疑似被入侵（体检发现了异常的后门端口），请帮我恢复出厂并重新下发配置，或者更换一台新光猫。”"),
            ],
            Family::Generic => vec![
                s("在路由器后台的 {reset} 里选择恢复出厂，或在通电时用牙签按住机身『Reset』小孔约 5–10 秒后松开。"),
                n("恢复后按说明书重新设置上网，并设置新的管理密码和 WiFi 密码。", "恢复出厂会清空宽带账号等设置。如果路由器是自己拨号上网的，先准备好宽带账号和密码（可打运营商客服查询）。"),
            ],
        },
        "@pc_dns_auto" | "@pc_dns_public" => {
            let auto = id == "@pc_dns_auto";
            match os {
                HostOs::Windows => vec![
                    s("在电脑上：按键盘上的 Win+R，输入 ncpa.cpl 后回车，打开『网络连接』。"),
                    s("右键你正在使用的网络（无线叫『WLAN』，网线叫『以太网』）→『属性』→ 双击『Internet 协议版本 4 (TCP/IPv4)』。"),
                    if auto {
                        n("选择『自动获得 DNS 服务器地址』，点『确定』保存。", "如果想手动指定，可以选『使用下面的 DNS 服务器地址』，填 223.5.5.5 和 119.29.29.29（阿里、腾讯的公共 DNS）。")
                    } else {
                        n("选择『使用下面的 DNS 服务器地址』，首选填 223.5.5.5，备用填 119.29.29.29（阿里、腾讯的公共 DNS），点『确定』保存。", "以后想恢复，选回『自动获得 DNS 服务器地址』即可。")
                    },
                ],
                HostOs::MacOs => vec![
                    s("在电脑上：点屏幕左上角苹果菜单 →『系统设置』（旧版叫『系统偏好设置』）→『网络』。"),
                    s("选中正在使用的 Wi‑Fi 或以太网，点『详细信息…』（旧版点『高级…』），切到『DNS』。"),
                    if auto {
                        n("选中你不认识的 DNS 地址，点『−』删除；列表为空时会自动使用路由器下发的 DNS。点『好』保存。", "想手动指定的话，点『+』添加 223.5.5.5 和 119.29.29.29。")
                    } else {
                        n("删除不认识的地址，点『+』添加 223.5.5.5 和 119.29.29.29（阿里、腾讯的公共 DNS），点『好』保存。", "以后想恢复，把这两个地址删掉即可。")
                    },
                ],
                HostOs::Other => vec![
                    s("在电脑上：打开系统的网络设置，找到当前连接（WiFi 或有线）的 IPv4 设置。"),
                    if auto {
                        n("把 DNS 改为『自动』，保存后重新连接网络。", "手机上：在 WiFi 列表里点当前网络的详情，把『IP 设置 / DNS』改回自动（DHCP）。")
                    } else {
                        n("把 DNS 改为手动，填 223.5.5.5 和 119.29.29.29（阿里、腾讯的公共 DNS），保存后重新连接网络。", "以后想恢复，改回『自动』即可。")
                    },
                ],
            }
        }
        "@pc_time" => vec![match os {
            HostOs::Windows => s("确认电脑时间正确：在任务栏右下角的时间上点右键 →『调整日期和时间』，打开『自动设置时间』，再点『立即同步』。"),
            HostOs::MacOs => s("确认电脑时间正确：苹果菜单 →『系统设置』→『通用』→『日期与时间』，打开『自动设置时间和日期』。"),
            HostOs::Other => s("确认电脑时间正确：在系统设置里打开『自动设置日期和时间』，并和手机上的时间对一对。"),
        }],
        "@pc_rootcert" => match os {
            HostOs::Windows => vec![
                s("按 Win+R，输入 certmgr.msc 后回车。"),
                s("在左侧展开『受信任的根证书颁发机构』→『证书』。"),
                n("在右侧列表里找到报告『技术细节』中提到的证书名称（看『颁发给』一栏），右键 →『删除』→『是』。", "只删除报告里点名的那一个。列表里其他证书（如 DigiCert、GlobalSign、Microsoft 等）是系统正常需要的，不要乱删。"),
                n("如果在这里找不到，按 Win+R 输入 certlm.msc 再找一遍。", "certlm.msc 里是整台电脑共用的证书，删除时需要管理员权限。"),
            ],
            HostOs::MacOs => vec![
                s("打开『访达』→『应用程序』→『实用工具』→『钥匙串访问』。"),
                s("在左侧分别选择『登录』和『系统』钥匙串，上方切到『证书』。"),
                n("找到报告『技术细节』中提到的证书名称，右键 →『删除』，按提示输入电脑开机密码。", "只删除报告里点名的那一个，其他系统证书不要动。"),
            ],
            HostOs::Other => vec![n(
                "在系统的证书管理工具里找到报告『技术细节』中点名的根证书并删除。",
                "Linux 上一般在 /usr/local/share/ca-certificates/ 下，删除后运行 sudo update-ca-certificates；Firefox 等浏览器可能另有自己的证书列表。",
            )],
        },
        _ => return None,
    };
    Some((v, id.starts_with("@pc_")))
}

/// 替换 `{key}` 占位符。未知的占位符原样保留（单元测试保证不会出现）。
fn fill(text: &str, ctx: &GuideCtx) -> String {
    let mut out = String::with_capacity(text.len() + 32);
    let mut rest = text;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('}') {
            Some(end) => {
                let key = &after[..end];
                let rep = if key == "product" {
                    Some(product(ctx))
                } else {
                    where_(ctx.router, key).map(|s| s.to_string())
                };
                match rep {
                    Some(r) => out.push_str(&r),
                    None => {
                        out.push('{');
                        out.push_str(key);
                        out.push('}');
                    }
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

// ---------------------------------------------------------------------------
// 选择与组装
// ---------------------------------------------------------------------------

fn spec_score(sp: &Spec, ctx: &GuideCtx) -> Option<u32> {
    let mut score = 0;
    match sp.fam {
        Fam::Any => {}
        Fam::Gateway => {
            if !ctx.on_gateway {
                return None;
            }
            score += 2;
        }
        Fam::Is(f) => {
            if !ctx.on_gateway || ctx.router != f {
                return None;
            }
            score += 4;
        }
    }
    if !sp.kinds.is_empty() {
        match ctx.target_kind {
            Some(k) if !ctx.on_gateway && sp.kinds.contains(&k) => score += 2,
            _ => return None,
        }
    }
    if !sp.vendors.is_empty() {
        if !sp.vendors.iter().any(|v| ctx.target_text.contains(v)) {
            return None;
        }
        score += 3;
    }
    Some(score)
}

/// 为一条规则选出最贴切的教程并组装。没有对应教程时返回 None。
pub fn guide_for(rule_id: &str, ctx: &GuideCtx) -> Option<Guide> {
    let mut best: Option<(&Spec, u32)> = None;
    for sp in SPECS.iter().filter(|sp| sp.rules.contains(&rule_id)) {
        if let Some(sc) = spec_score(sp, ctx) {
            if best.map(|(_, b)| sc > b).unwrap_or(true) {
                best = Some((sp, sc));
            }
        }
    }
    let (sp, _) = best?;
    Some(build(sp, rule_id, ctx))
}

fn build(sp: &Spec, rule_id: &str, ctx: &GuideCtx) -> Guide {
    let mut raw: Vec<St> = vec![];
    if rule_id == "EXP-SUSP" {
        raw.push(ASK_CONFIRM_SUSP);
    }
    let mut uses_os = false;
    for &(text, note) in sp.steps {
        if text.starts_with('@') {
            if let Some((v, os)) = snippet(text, ctx) {
                uses_os |= os;
                raw.extend(v);
                continue;
            }
        }
        raw.push((text, note));
    }
    let steps = raw
        .into_iter()
        .map(|(t, nt)| GuideStep {
            text: fill(t, ctx),
            note: nt.map(|x| fill(x, ctx)),
        })
        .collect();
    let mut applies_to = fill(sp.applies_to, ctx);
    if uses_os {
        applies_to.push_str(&format!("；电脑上的步骤按 {} 编写", ctx.os.label()));
    }
    Guide {
        title: fill(sp.title, ctx),
        steps,
        applies_to,
        source_note: SOURCE_NOTE.to_string(),
        verified: false,
    }
}

/// 这条结论是否应该附带教程（红/黄，或少数可操作的灰色结论）。
pub fn wants_guide(f: &Finding) -> bool {
    match f.severity {
        Severity::Red | Severity::Yellow => true,
        Severity::Gray => GRAY_ACTIONABLE.contains(&f.rule_id.as_str()),
        Severity::Green => false,
    }
}

fn device_text(d: &Device) -> String {
    let mut s = format!(
        "{} {} {} {}",
        d.vendor.clone().unwrap_or_default(),
        d.model.clone().unwrap_or_default(),
        d.hostnames.join(" "),
        d.clues.join(" ")
    );
    for p in &d.open_ports {
        s.push(' ');
        s.push_str(p.detail.as_deref().unwrap_or_default());
        s.push(' ');
        s.push_str(p.banner.as_deref().unwrap_or_default());
    }
    s.to_lowercase()
}

/// 判断一台网关类设备属于哪个界面家族。
pub fn family_of(d: &Device) -> (Family, Brand) {
    let text = device_text(d);
    let brand = detect_brand(&text);
    let ont_words = [
        "echolife",
        "hg8",
        "zxhn f",
        "hg6",
        "an5506",
        "光猫",
        "gpon",
        "epon",
        "天翼网关",
    ];
    let ont = d.kind == DeviceKind::Ont
        || matches!(brand, Brand::Fiberhome)
        || (matches!(brand, Brand::Huawei | Brand::Zte)
            && ont_words.iter().any(|w| text.contains(w)));
    let fam = if ont {
        Family::Ont
    } else {
        match brand {
            Brand::Xiaomi => Family::Xiaomi,
            Brand::TpLink => Family::TpLink,
            _ => Family::Generic,
        }
    };
    (fam, brand)
}

fn is_gatewayish(d: &Device) -> bool {
    d.is_gateway || d.kind == DeviceKind::Ont || d.sources.iter().any(|s| s == "upstream")
}

/// 构造某条结论的选择上下文。
pub fn ctx_for(f: &Finding, devices: &[Device], os: HostOs) -> GuideCtx {
    let gw = devices
        .iter()
        .find(|d| d.is_gateway)
        .or_else(|| devices.iter().find(|d| is_gatewayish(d)));
    let target = f.target.and_then(|ip| devices.iter().find(|d| d.ip == ip));
    let on_gateway = target.map(is_gatewayish).unwrap_or(true);
    let router_dev = if on_gateway { target.or(gw) } else { gw };
    let (router, router_brand) = router_dev
        .map(family_of)
        .unwrap_or((Family::Generic, Brand::Other));
    GuideCtx {
        router,
        router_brand,
        on_gateway,
        target_kind: target.map(|d| d.kind),
        target_text: target.map(device_text).unwrap_or_default(),
        os,
    }
}

/// 给需要的结论附上教程（保留原有的简短 `fix` 文本）。
pub fn attach(findings: &mut [Finding], devices: &[Device], os: HostOs) {
    for f in findings.iter_mut() {
        if !wants_guide(f) {
            continue;
        }
        let ctx = ctx_for(f, devices, os);
        f.guide = guide_for(&f.rule_id, &ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Module, OpenPort};
    use std::collections::BTreeSet;

    /// 只有绿色/灰色、不需要修复教程的规则。新增规则时必须二选一：加教程，或加到这里。
    const NO_GUIDE: &[&str] = &[
        "GW-ID", "GW-HTTP", "NAT-001", "DEV-LIST", "SELF-001", "TLS-000", "TLS-OK", "WIFI-000",
        "RT-UPNP",
    ];

    fn src_rule_ids() -> BTreeSet<String> {
        let re = regex::Regex::new(r#"Finding::new\(\s*"([A-Z0-9]+-[A-Z0-9]+)""#).unwrap();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut ids = BTreeSet::new();
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            for e in std::fs::read_dir(&dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "rs")
                    && !p.ends_with("remedy/guides.rs")
                {
                    let text = std::fs::read_to_string(&p).unwrap();
                    for c in re.captures_iter(&text) {
                        ids.insert(c[1].to_string());
                    }
                }
            }
        }
        ids
    }

    fn all_ctxs() -> Vec<GuideCtx> {
        let mut v = vec![];
        for router in [Family::Xiaomi, Family::TpLink, Family::Ont, Family::Generic] {
            for brand in [
                Brand::Huawei,
                Brand::Zte,
                Brand::Fiberhome,
                Brand::TpLink,
                Brand::Xiaomi,
                Brand::Other,
            ] {
                for os in [HostOs::Windows, HostOs::MacOs, HostOs::Other] {
                    v.push(GuideCtx {
                        router,
                        router_brand: brand,
                        os,
                        ..Default::default()
                    });
                    for (k, t) in [
                        (DeviceKind::Camera, "hikvision"),
                        (DeviceKind::Camera, "ezviz"),
                        (DeviceKind::Camera, "xiaomi"),
                        (DeviceKind::Camera, ""),
                        (DeviceKind::Tv, ""),
                        (DeviceKind::Phone, ""),
                        (DeviceKind::Nas, ""),
                        (DeviceKind::Unknown, ""),
                    ] {
                        v.push(GuideCtx {
                            router,
                            router_brand: brand,
                            os,
                            on_gateway: false,
                            target_kind: Some(k),
                            target_text: t.into(),
                        });
                    }
                }
            }
        }
        v
    }

    #[test]
    fn every_actionable_rule_has_a_guide() {
        let ids = src_rule_ids();
        assert!(ids.len() > 30, "解析源码得到的规则太少：{ids:?}");
        for id in NO_GUIDE {
            assert!(
                ids.contains(*id),
                "NO_GUIDE 中的 {id} 已不存在，请从列表移除"
            );
            assert!(
                !SPECS.iter().any(|s| s.rules.contains(id)),
                "{id} 既在 NO_GUIDE 又有教程"
            );
        }
        let ctx = GuideCtx::default();
        let mut missing = vec![];
        for id in &ids {
            if NO_GUIDE.contains(&id.as_str()) {
                continue;
            }
            // 通用教程：不依赖品牌/设备类型也必须能选出一份。
            let generic = SPECS.iter().any(|s| {
                s.rules.contains(&id.as_str()) && matches!(s.fam, Fam::Any) && s.kinds.is_empty()
            });
            if !generic || guide_for(id, &ctx).is_none() {
                missing.push(id.clone());
            }
        }
        assert!(
            missing.is_empty(),
            "这些规则可能为黄/红，但没有通用修复教程：{missing:?}"
        );
        // 教程里引用的规则编号必须真实存在（防止拼写错误）。
        for sp in SPECS {
            for r in sp.rules {
                assert!(ids.contains(*r), "教程引用了不存在的规则 {r}");
            }
        }
        for g in GRAY_ACTIONABLE {
            assert!(ids.contains(*g));
        }
    }

    #[test]
    fn all_guides_render_cleanly_in_every_context() {
        let ids: BTreeSet<&str> = SPECS.iter().flat_map(|s| s.rules.iter().copied()).collect();
        for ctx in all_ctxs() {
            for id in &ids {
                let Some(g) = guide_for(id, &ctx) else {
                    continue;
                };
                assert!(!g.verified);
                assert!(g.steps.len() >= 2, "{id} 步骤太少");
                for t in std::iter::once(&g.title)
                    .chain(std::iter::once(&g.applies_to))
                    .chain(g.steps.iter().map(|s| &s.text))
                    .chain(g.steps.iter().filter_map(|s| s.note.as_ref()))
                {
                    assert!(
                        !t.contains('{') && !t.contains('}'),
                        "{id} 有未替换的占位符：{t}"
                    );
                    assert!(!t.starts_with('@'), "{id} 有未展开的片段：{t}");
                    assert!(!t.trim().is_empty());
                    // 安全红线：不能建议关闭防火墙、刷破解固件等。
                    for bad in ["关闭防火墙", "关掉防火墙", "刷入破解", "超级密码是"]
                    {
                        assert!(!t.contains(bad), "{id} 含有危险建议“{bad}”：{t}");
                    }
                }
            }
        }
    }

    fn dev(ip: &str, kind: DeviceKind, vendor: &str) -> Device {
        let mut d = Device::new(ip.parse().unwrap());
        d.kind = kind;
        d.vendor = Some(vendor.into());
        d
    }

    #[test]
    fn brand_selection() {
        let mut gw = dev("192.168.31.1", DeviceKind::Router, "Xiaomi");
        gw.is_gateway = true;
        gw.open_ports.push(OpenPort {
            port: 80,
            proto: "tcp".into(),
            service: "http".into(),
            banner: None,
            tags: vec![],
            detail: Some("MiWiFi".into()),
        });
        let cam = dev(
            "192.168.31.20",
            DeviceKind::Camera,
            "Hangzhou Hikvision Digital Technology",
        );
        let tv = dev("192.168.31.30", DeviceKind::Tv, "Skyworth");
        let devices = vec![gw.clone(), cam, tv];

        // 无目标的路由器结论 → 小米菜单与登录方式
        let f = Finding::new("UPNP-001", Module::Gateway, Severity::Yellow, "t");
        let g = guide_for("UPNP-001", &ctx_for(&f, &devices, HostOs::Windows)).unwrap();
        assert!(g.applies_to.contains("小米"));
        assert!(g.steps.iter().any(|s| s.text.contains("192.168.31.1")));
        assert!(g
            .steps
            .iter()
            .any(|s| s.text.contains("『高级设置』→『UPnP』")));

        // 海康摄像头的 RTSP → 海康专用教程
        let f = Finding::new("EXP-RTSP", Module::Exposure, Severity::Yellow, "t")
            .target("192.168.31.20".parse().unwrap());
        let g = guide_for("EXP-RTSP", &ctx_for(&f, &devices, HostOs::Windows)).unwrap();
        assert!(g.applies_to.contains("海康"), "{}", g.applies_to);

        // 电视盒子的 ADB → 电视教程
        let f = Finding::new("EXP-ADB", Module::Exposure, Severity::Red, "t")
            .target("192.168.31.30".parse().unwrap());
        let g = guide_for("EXP-ADB", &ctx_for(&f, &devices, HostOs::Windows)).unwrap();
        assert!(g.applies_to.contains("电视"));

        // 光猫上的 telnet → 打运营商电话，并给出原话
        let mut ont = dev("192.168.1.1", DeviceKind::Ont, "Huawei");
        ont.clues.push("HUAWEI EchoLife HG8546M".into());
        ont.sources.push("upstream".into());
        let devices2 = vec![gw.clone(), ont];
        let f = Finding::new("EXP-TELNET", Module::Exposure, Severity::Yellow, "t")
            .target("192.168.1.1".parse().unwrap());
        let g = guide_for("EXP-TELNET", &ctx_for(&f, &devices2, HostOs::Windows)).unwrap();
        assert!(g.applies_to.contains("华为光猫"), "{}", g.applies_to);
        assert!(g.steps.iter().any(|s| s.text.contains("10000")));
        assert!(g.steps.iter().any(|s| s.text.contains("关闭光猫的 telnet")));

        // TP-Link
        let mut tp = dev("192.168.1.1", DeviceKind::Router, "TP-LINK");
        tp.is_gateway = true;
        let f = Finding::new("RT-DMZ", Module::Gateway, Severity::Yellow, "t");
        let g = guide_for("RT-DMZ", &ctx_for(&f, &[tp], HostOs::MacOs)).unwrap();
        assert!(g.steps.iter().any(|s| s.text.contains("tplogin.cn")));
        assert!(g.steps.iter().any(|s| s.text.contains("DMZ 主机")));

        // 电脑端步骤随操作系统变化
        let f = Finding::new("TLS-002", Module::Mitm, Severity::Yellow, "t");
        let win = guide_for("TLS-002", &ctx_for(&f, &[], HostOs::Windows)).unwrap();
        let mac = guide_for("TLS-002", &ctx_for(&f, &[], HostOs::MacOs)).unwrap();
        assert!(win.steps.iter().any(|s| s.text.contains("certmgr.msc")));
        assert!(mac.steps.iter().any(|s| s.text.contains("钥匙串访问")));
        assert!(win.applies_to.contains("Windows") && mac.applies_to.contains("macOS"));

        // 华为路由器（非光猫）不应走光猫流程
        let mut hw = dev("192.168.3.1", DeviceKind::Router, "Huawei");
        hw.is_gateway = true;
        assert_eq!(family_of(&hw).0, Family::Generic);
    }

    #[test]
    fn attach_only_actionable() {
        let mut fs = vec![
            Finding::new("UPNP-001", Module::Gateway, Severity::Yellow, "t"),
            Finding::new("UPNP-001", Module::Gateway, Severity::Green, "t"),
            Finding::new("GW-LOGIN", Module::Gateway, Severity::Gray, "t"),
            Finding::new("DNS-004", Module::Mitm, Severity::Gray, "t"),
        ];
        attach(&mut fs, &[], HostOs::Other);
        assert!(fs[0].guide.is_some());
        assert!(fs[1].guide.is_none());
        assert!(fs[2].guide.is_some());
        assert!(fs[3].guide.is_none());
        // 保留原来的简短 fix 字段（attach 不改它）
        let json = serde_json::to_string(&fs[1]).unwrap();
        assert!(!json.contains("\"guide\""), "无教程时不输出 guide 字段");
        let back: Finding = serde_json::from_str(&serde_json::to_string(&fs[0]).unwrap()).unwrap();
        assert_eq!(back.guide, fs[0].guide);
    }

    #[test]
    fn susp_gets_confirmation_first() {
        let g = guide_for(
            "EXP-SUSP",
            &GuideCtx {
                on_gateway: false,
                target_kind: Some(DeviceKind::Unknown),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(g.steps[0].text.contains("先确认"));
    }
}
