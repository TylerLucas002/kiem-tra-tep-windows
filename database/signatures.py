from dataclasses import dataclass


TROJAN_DEMO_FILE = "demo_trojan.exe"
TROJAN_DEMO_LABEL = "DEMO-02"
EXE_REVIEW_DEMO_SHA256 = "9c2dc6ee755ea8bf01029b4d3a226e5dd190f6e099e2800c9441595e2bcd9272"
ZIP_BOMB_TYPE = "ZipBomb"


@dataclass(frozen=True)
class MalwareFamily:
    category: str
    plain_type: str
    description: str
    publisher: str
    source: str | None
    hashes: tuple[str, ...]
    related_categories: tuple[str, ...] = ()


MALWARE_FAMILIES = {
    "Zip bomb": MalwareFamily(
        category=ZIP_BOMB_TYPE,
        plain_type="Tệp nén có thể làm cạn tài nguyên khi giải nén",
        description="Mẫu 42.zip đã biết có thể làm đầy ổ đĩa hoặc khiến máy quá tải khi giải nén.",
        publisher="Kho dấu vân tay của ứng dụng",
        source=None,
        hashes=("bbd05de19aa2af1455c0494639215898a15286d9b05073b6c4817fe24b2c36fa",),
    ),
    "Akira": MalwareFamily(
        category="Ransomware",
        plain_type="Mã độc tống tiền",
        description="Akira có thể khóa dữ liệu để đòi tiền chuộc. Kẻ tấn công còn có thể lấy cắp dữ liệu và dọa công khai.",
        publisher="CISA",
        source="https://www.cisa.gov/sites/default/files/2024-04/aa24-109a-stopransomware-akira-ransomware_2.pdf#page=7",
        hashes=(
            "0b5b31af5956158bfbd14f6cbf4f1bca23c5d16a40dbf3758f3289146c565f43",
            "0d700ca5f6cc093de4abba9410480ee7a8870d5e8fe86c9ce103eec3872f225f",
            "a2df5477cf924bd41241a3326060cc2f913aff2379858b148ddec455e4da67bc",
            "03aa12ac2884251aa24bf0ccd854047de403591a8537e6aba19e822807e06a45",
            "2e88e55cc8ee364bf90e7a51671366efb3dac3e9468005b044164ba0f1624422",
            "40221e1c2e0c09bc6104548ee847b6ec790413d6ece06ad675fff87e5b8dc1d5",
            "5ea65e2bb9d245913ad69ce90e3bd9647eb16d992301145372565486c77568a2",
            "643061ac0b51f8c77f2ed202dc91afb9879f796ddd974489209d45f84f644562",
            "6f9d50bab16b2532f4683eeb76bd25449d83bdd6c85bf0b05f716a4b49584f84",
            "fef09b0aa37cbdb6a8f60a6bd8b473a7e5bffdc7fd2e952444f781574abccf64",
        ),
    ),
    "LummaC2": MalwareFamily(
        category="Infostealer",
        plain_type="Mã độc đánh cắp thông tin",
        description="LummaC2 có thể lấy cắp thông tin đăng nhập và dữ liệu nhạy cảm từ trình duyệt.",
        publisher="FBI và CISA",
        source="https://www.fbi.gov/file-repository/cyber-alerts/threat-actors-deploy-lummac2-malware-to-exfiltrate-sensitive-data-from-organizations-052125.pdf#page=9",
        hashes=(
            "2f31d00feefe181f2d8b69033b382462ff19c35367753e6906ed80f815a7924f",
            "19cc41a0a056e503cc2137e19e952814fbdf14f8d83f799aea9b96abff11efbb",
            "4d74f8e12ff69318be5eb383b4e56178817e84e83d3607213160276a7328ab5d",
            "325daeb781f3416a383343820064c8e98f2e31753cd71d76a886fe0dbb4fe59a",
        ),
    ),
    "AsyncRAT": MalwareFamily(
        category="RAT",
        plain_type="Mã độc điều khiển từ xa",
        description="AsyncRAT có thể cho người khác điều khiển máy từ xa, chụp màn hình và ghi lại phím bấm.",
        publisher="Unit 42",
        source="https://unit42.paloaltonetworks.com/dll-hijacking-techniques/",
        hashes=(
            "54fc9f4699d8fb59ce1635df5aaa2994b5d924d7b4d7626e1b5d9a406bef899d",
            "10fec9bf8d695ab14b1329cc6ca6d303d87617ffa76e3e4cc46f8f542e062d70",
            "69985edc2510803cfd862bdf87c59cc963be1bde5e08a0f10c0fd109c2134eab",
            "2ea71c9cbb949e96da71716d8a431952632b954c7fc5ba87e6f84684957f07ef",
            "a8b7aaede89c587525906fa24f392b1ce0b4a73c6193eb6db95b586ae378649c",
            "27b8bfe997400a956cd7ec9a3f68e198fe690562d909185b7d41b1e9ce31c53f",
            "e4fdc02f196cedb98d2098b6993f6e28976abe9b5c8e9f9752dea493b9d1dcb9",
        ),
    ),
    "Emotet": MalwareFamily(
        category="Trojan",
        plain_type="Mã độc Trojan",
        description="Stratosphere Laboratory ghi nhãn dự kiến Emotet cho mẫu CTU-276-1.",
        publisher="Stratosphere Laboratory (CTU-276-1)",
        source="https://www.stratosphereips.org/datasets-malware",
        hashes=("772952382615bda53767e925e696fb31c5554e670f6f38f44c51a2422ff968ad",),
    ),
    "Sality": MalwareFamily(
        "Virus", "Virus lây nhiễm tệp",
        "Unit 42 ghi nhận đây là một tệp đã bị virus Sality lây nhiễm.", "Unit 42",
        "https://unit42.paloaltonetworks.com/tailoring-sandbox-techniques/",
        ("a3b2de8f0d648f3e157300d0a88971919eb273b7d1c7b9ed023f26b5cc0ac3ca",),
    ),
    "Mirai.B": MalwareFamily(
        "Worm", "Sâu máy tính đưa thiết bị vào botnet",
        "Mẫu Mirai.B có thể tự lây và đưa thiết bị mạng vào botnet.", "FortiGuard Labs",
        "https://www.fortinet.com/blog/threat-research/disassembling-linux-mirai-b-worm",
        ("1fce697993690d41f75e0e6ed522df49d73a038f7e02733ec239c835579c40bf",),
        related_categories=("Botnet",),
    ),
    "Agent Tesla": MalwareFamily(
        "Spyware", "Phần mềm gián điệp và ghi phím",
        "Biến thể Agent Tesla được công bố có chức năng thu thập dữ liệu nhạy cảm và ghi phím.", "FortiGuard Labs",
        "https://www.fortinet.com/blog/threat-research/phishing-malware-hijacks-bitcoin-addresses-and-delivers-new-agent-tesla-variant",
        ("6fed3e1d302b9df7893248367ed06f8a4f5ba2d3b7547e3f49d1d00a7718a8b4",),
        related_categories=("Keylogger",),
    ),
    "Kyle and Stan (trình tải Windows)": MalwareFamily(
        "Adware", "Trình tải phần mềm quảng cáo và gián điệp",
        "Cisco Talos xác định đây là trình tải phần mềm quảng cáo và phần mềm gián điệp trên Windows.", "Cisco Talos",
        "https://blog.talosintelligence.com/threat-spotlight-and-stan-malvertising/",
        ("ee87af42dda91f6ed6ccedcd20736cb1d00a96f26138c0c6698c9837c1525dee",),
    ),
    "Pandora": MalwareFamily(
        "Rootkit", "Rootkit có khả năng che giấu hoạt động",
        "Trend Micro công bố mẫu này thuộc họ Pandora rootkit.", "Trend Micro",
        "https://documents.trendmicro.com/assets/Appendix_Iron-Tiger-APT-Updates-Toolkit-With-Evolved-SysUpdate-Malware-Updated.pdf#page=2",
        ("15d404e03f1335a3e4a9e691a3f57b3765823249d5f28a23a728dab6f19cedc0",),
    ),
    "SUPERNOVA": MalwareFamily(
        "Backdoor", "Cửa hậu trong ứng dụng web",
        "Đây là thư viện giả mạo được SolarWinds công bố, chứa cửa hậu SUPERNOVA.", "SolarWinds",
        "https://www.solarwinds.com/sa-overview/securityadvisory/faq",
        ("c15abaf51e78ca56c0376522d699c978217bf041a3bd3c71d09193efa5717c71",),
    ),
    "Moobot": MalwareFamily(
        "Botnet", "Mã độc đưa thiết bị vào mạng botnet",
        "FortiGuard xác định mẫu này là Moobot, biến thể dựa trên Mirai nhắm vào thiết bị mạng.", "FortiGuard Labs",
        "https://www.fortinet.com/blog/threat-research/mirai-based-botnet-moobot-targets-hikvision-vulnerability",
        ("38414bb5850a7076f4b33bf81bac9db0376a4df188355fac39d80193d7c7f557",),
    ),
}

FAMILY_DEMOS = {
    "Akira": ("demo_akira.exe", "DEMO-03"),
    "LummaC2": ("demo_lummac2.exe", "DEMO-04"),
    "AsyncRAT": ("demo_asyncrat.exe", "DEMO-05"),
}
