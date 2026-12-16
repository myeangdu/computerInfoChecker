"""
Python을 활용한 컴퓨터 하드웨어 정보 수집 및 시스템 보안 분석

수집 정보와 연계
  - CPU 모델 및 코어 수  : CPU 구조          / 시스템 환경 식별
  - CPU 아키텍처        : 명령어 집합        / 프로그램 실행 환경 분석
  - RAM 용량 및 사용량   : 주기억장치         / 시스템 자원 모니터링
  - 저장장치 용량        : 보조기억장치       / 저장장치 관리
  - 운영체제 정보        : 시스템 소프트웨어   / 보안 업데이트 관리
  - GPU 정보            : 그래픽 처리 장치    / 시스템 구성 분석
  - 시스템 가동 시간     : 운영체제 관리       / 시스템 상태 점검

표준 라이브러리만으로 동작합니다. (psutil이 설치되어 있으면 함께 사용)
실행: python computer_info_checker.py
"""

import datetime
import json
import os
import platform
import shutil
import subprocess
import sys

try:
    import psutil  # 선택 사항
except ImportError:
    psutil = None

SYSTEM = platform.system()  # 'Windows', 'Linux', 'Darwin'


# ---------------------------------------------------------------------------
# 공통 도우미 함수
# ---------------------------------------------------------------------------
def run(cmd, timeout=15):
    """외부 명령을 실행하고 출력 문자열을 돌려준다. 실패하면 빈 문자열."""
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=timeout)
        return out.stdout.decode("utf-8", errors="replace").strip()
    except Exception:
        return ""


def powershell_json(command):
    """PowerShell 명령 결과를 JSON으로 받아 파이썬 객체로 변환한다 (Windows 전용)."""
    script = (
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
        f"{command} | ConvertTo-Json -Compress"
    )
    text = run(["powershell", "-NoProfile", "-Command", script])
    if not text:
        return None
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    return data


def as_list(data):
    if data is None:
        return []
    return data if isinstance(data, list) else [data]


def human_bytes(n):
    """바이트 수를 사람이 읽기 쉬운 단위로 바꾼다."""
    if n is None:
        return "알 수 없음"
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def format_duration(seconds):
    seconds = int(seconds)
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, _ = divmod(rem, 60)
    return f"{days}일 {hours}시간 {minutes}분"


# ---------------------------------------------------------------------------
# 1. CPU 모델 및 코어 수  (교과: CPU 구조 / 보안: 시스템 환경 식별)
# ---------------------------------------------------------------------------
def get_cpu_info():
    model = ""
    physical = None
    logical = os.cpu_count()

    if SYSTEM == "Windows":
        cpus = as_list(powershell_json(
            "Get-CimInstance Win32_Processor | "
            "Select-Object Name,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed"
        ))
        if cpus:
            model = ", ".join(c.get("Name", "").strip() for c in cpus)
            physical = sum(c.get("NumberOfCores") or 0 for c in cpus) or None
            logical = sum(c.get("NumberOfLogicalProcessors") or 0 for c in cpus) or logical
    elif SYSTEM == "Linux":
        try:
            with open("/proc/cpuinfo", encoding="utf-8") as f:
                for line in f:
                    if line.lower().startswith("model name"):
                        model = line.split(":", 1)[1].strip()
                        break
        except OSError:
            pass
    elif SYSTEM == "Darwin":
        model = run(["sysctl", "-n", "machdep.cpu.brand_string"])
        physical = int(run(["sysctl", "-n", "hw.physicalcpu"]) or 0) or None

    if psutil and physical is None:
        physical = psutil.cpu_count(logical=False)

    usage = psutil.cpu_percent(interval=1) if psutil else None

    return {
        "모델": model or platform.processor() or "알 수 없음",
        "물리 코어 수": physical if physical else "알 수 없음",
        "논리 프로세서 수(스레드)": logical,
        "CPU 사용률(%)": usage if usage is not None else "psutil 필요",
    }


# ---------------------------------------------------------------------------
# 2. CPU 아키텍처  (교과: 명령어 집합 / 보안: 프로그램 실행 환경 분석)
# ---------------------------------------------------------------------------
ISA_DESCRIPTION = {
    "AMD64": "x86-64 (CISC, 64비트)",
    "X86_64": "x86-64 (CISC, 64비트)",
    "X86": "x86 (CISC, 32비트)",
    "I386": "x86 (CISC, 32비트)",
    "I686": "x86 (CISC, 32비트)",
    "ARM64": "ARMv8 (RISC, 64비트)",
    "AARCH64": "ARMv8 (RISC, 64비트)",
    "ARMV7L": "ARMv7 (RISC, 32비트)",
}


def get_arch_info():
    machine = platform.machine()
    return {
        "아키텍처(machine)": machine,
        "명령어 집합 분류": ISA_DESCRIPTION.get(machine.upper(), "기타"),
        "운영체제 비트": platform.architecture()[0],
        "Python 실행 비트": "64bit" if sys.maxsize > 2**32 else "32bit",
    }


# ---------------------------------------------------------------------------
# 3. RAM 용량 및 사용량  (교과: 주기억장치 / 보안: 시스템 자원 모니터링)
# ---------------------------------------------------------------------------
def _windows_memory():
    import ctypes

    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong),
            ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    stat = MEMORYSTATUSEX()
    stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))
    return stat.ullTotalPhys, stat.ullAvailPhys


def _linux_memory():
    info = {}
    with open("/proc/meminfo", encoding="utf-8") as f:
        for line in f:
            key, value = line.split(":", 1)
            info[key] = int(value.split()[0]) * 1024
    return info["MemTotal"], info.get("MemAvailable", info["MemFree"])


def get_memory_info():
    total = avail = None
    try:
        if psutil:
            vm = psutil.virtual_memory()
            total, avail = vm.total, vm.available
        elif SYSTEM == "Windows":
            total, avail = _windows_memory()
        elif SYSTEM == "Linux":
            total, avail = _linux_memory()
        elif SYSTEM == "Darwin":
            total = int(run(["sysctl", "-n", "hw.memsize"]) or 0) or None
    except Exception:
        pass

    result = {"전체 용량": human_bytes(total)}
    if total and avail is not None:
        used = total - avail
        result.update({
            "사용 중": human_bytes(used),
            "사용 가능": human_bytes(avail),
            "사용률(%)": round(used / total * 100, 1),
        })
    return result


# ---------------------------------------------------------------------------
# 4. 저장장치 용량  (교과: 보조기억장치 / 보안: 저장장치 관리)
# ---------------------------------------------------------------------------
def get_disk_info():
    if SYSTEM == "Windows":
        import string
        mounts = [f"{d}:\\" for d in string.ascii_uppercase if os.path.exists(f"{d}:\\")]
    elif psutil:
        mounts = [p.mountpoint for p in psutil.disk_partitions(all=False)]
    else:
        mounts = ["/"]

    disks = []
    for m in mounts:
        try:
            u = shutil.disk_usage(m)
        except (OSError, PermissionError):
            continue
        if u.total == 0:
            continue
        disks.append({
            "드라이브": m,
            "전체": human_bytes(u.total),
            "사용": human_bytes(u.used),
            "남은 공간": human_bytes(u.free),
            "사용률(%)": round(u.used / u.total * 100, 1),
        })

    # 물리 디스크 종류(SSD/HDD) - Windows
    physical = []
    if SYSTEM == "Windows":
        for d in as_list(powershell_json(
            "Get-PhysicalDisk | Select-Object FriendlyName,MediaType,Size"
        )):
            physical.append({
                "이름": d.get("FriendlyName"),
                "종류": d.get("MediaType"),
                "크기": human_bytes(d.get("Size")),
            })
    return {"볼륨": disks, "물리 디스크": physical}


# ---------------------------------------------------------------------------
# 5. 운영체제 정보  (교과: 시스템 소프트웨어 / 보안: 보안 업데이트 관리)
# ---------------------------------------------------------------------------
def get_os_info():
    info = {
        "운영체제": platform.system(),
        "릴리스": platform.release(),
        "버전": platform.version(),
        "컴퓨터 이름": platform.node(),
    }

    if SYSTEM == "Windows":
        os_data = powershell_json(
            "Get-CimInstance Win32_OperatingSystem | Select-Object Caption,BuildNumber"
        )
        if os_data:
            info["제품명"] = os_data.get("Caption")
            info["빌드 번호"] = os_data.get("BuildNumber")
        # 최근 설치된 업데이트(핫픽스)
        hotfix = powershell_json(
            "Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | "
            "Select-Object -First 1 HotFixID,"
            "@{n='Date';e={$_.InstalledOn.ToString('yyyy-MM-dd')}}"
        )
        if hotfix:
            info["최근 업데이트"] = f"{hotfix.get('HotFixID')} ({hotfix.get('Date')})"
            info["_last_update_date"] = hotfix.get("Date")
    elif SYSTEM == "Linux":
        try:
            with open("/etc/os-release", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("PRETTY_NAME="):
                        info["제품명"] = line.split("=", 1)[1].strip().strip('"')
        except OSError:
            pass
    elif SYSTEM == "Darwin":
        info["제품명"] = "macOS " + platform.mac_ver()[0]
    return info


# ---------------------------------------------------------------------------
# 6. GPU 정보  (교과: 그래픽 처리 장치 / 보안: 시스템 구성 분석)
# ---------------------------------------------------------------------------
def get_gpu_info():
    gpus = []
    if SYSTEM == "Windows":
        for g in as_list(powershell_json(
            "Get-CimInstance Win32_VideoController | Select-Object Name,DriverVersion,"
            "@{n='DriverDate';e={if($_.DriverDate){$_.DriverDate.ToString('yyyy-MM-dd')}}},"
            "CurrentHorizontalResolution,CurrentVerticalResolution"
        )):
            res = ""
            if g.get("CurrentHorizontalResolution"):
                res = f"{g['CurrentHorizontalResolution']}x{g['CurrentVerticalResolution']}"
            gpus.append({
                "이름": g.get("Name"),
                "드라이버 버전": g.get("DriverVersion"),
                "드라이버 날짜": g.get("DriverDate"),
                "해상도": res or "-",
            })
    elif SYSTEM == "Linux":
        for line in run(["lspci"]).splitlines():
            if "VGA" in line or "3D controller" in line:
                gpus.append({"이름": line.split(":", 2)[-1].strip()})
    elif SYSTEM == "Darwin":
        for line in run(["system_profiler", "SPDisplaysDataType"]).splitlines():
            if "Chipset Model" in line:
                gpus.append({"이름": line.split(":", 1)[1].strip()})

    # NVIDIA GPU라면 VRAM 정보 추가
    smi = run(["nvidia-smi", "--query-gpu=name,memory.total,memory.used",
               "--format=csv,noheader"])
    for line in smi.splitlines():
        name, total, used = [x.strip() for x in line.split(",")]
        for g in gpus:
            if name in (g.get("이름") or ""):
                g["VRAM"] = f"{used} / {total}"
    return gpus or [{"이름": "확인 불가"}]


# ---------------------------------------------------------------------------
# 7. 시스템 가동 시간  (교과: 운영체제 관리 / 보안: 시스템 상태 점검)
# ---------------------------------------------------------------------------
def get_uptime_seconds():
    if psutil:
        return datetime.datetime.now().timestamp() - psutil.boot_time()
    if SYSTEM == "Windows":
        import ctypes
        ctypes.windll.kernel32.GetTickCount64.restype = ctypes.c_ulonglong
        return ctypes.windll.kernel32.GetTickCount64() / 1000
    if SYSTEM == "Linux":
        with open("/proc/uptime", encoding="utf-8") as f:
            return float(f.read().split()[0])
    if SYSTEM == "Darwin":
        # 예: { sec = 1700000000, usec = 0 } ...
        text = run(["sysctl", "-n", "kern.boottime"])
        try:
            sec = int(text.split("sec =")[1].split(",")[0])
            return datetime.datetime.now().timestamp() - sec
        except (IndexError, ValueError):
            return None
    return None


def get_uptime_info():
    sec = get_uptime_seconds()
    if sec is None:
        return {"가동 시간": "알 수 없음"}
    boot = datetime.datetime.now() - datetime.timedelta(seconds=sec)
    return {
        "마지막 부팅": boot.strftime("%Y-%m-%d %H:%M:%S"),
        "가동 시간": format_duration(sec),
        "_seconds": sec,
    }


# ---------------------------------------------------------------------------
# 보안 분석: 수집한 정보로 위험 요소를 점검한다
# ---------------------------------------------------------------------------
def analyze_security(data):
    """각 항목을 [양호]/[주의]/[위험]으로 판정하고 근거와 권고를 돌려준다."""
    results = []

    def add(level, item, message):
        results.append({"판정": level, "항목": item, "내용": message})

    # CPU 아키텍처
    arch = data["CPU 아키텍처"]
    if arch["운영체제 비트"] == "64bit":
        add("양호", "CPU 아키텍처",
            "64비트 환경입니다. ASLR·DEP 같은 메모리 보호 기능이 더 효과적으로 동작합니다.")
    else:
        add("주의", "CPU 아키텍처",
            "32비트 환경입니다. 메모리 보호 기능이 약하고 최신 보안 소프트웨어 지원이 제한될 수 있습니다.")

    # CPU 사용률
    cpu_usage = data["CPU"].get("CPU 사용률(%)")
    if isinstance(cpu_usage, (int, float)):
        if cpu_usage >= 90:
            add("주의", "CPU 사용률",
                f"{cpu_usage}%로 매우 높습니다. 채굴형 악성코드 등 비정상 프로세스를 확인하세요.")
        else:
            add("양호", "CPU 사용률", f"{cpu_usage}%로 정상 범위입니다.")

    # RAM
    ram_usage = data["RAM"].get("사용률(%)")
    if isinstance(ram_usage, (int, float)):
        if ram_usage >= 90:
            add("위험", "RAM 사용률",
                f"{ram_usage}%입니다. 자원 고갈로 시스템이 불안정해질 수 있고, 악성 프로세스 여부를 점검해야 합니다.")
        elif ram_usage >= 75:
            add("주의", "RAM 사용률", f"{ram_usage}%로 다소 높습니다. 불필요한 프로그램을 정리하세요.")
        else:
            add("양호", "RAM 사용률", f"{ram_usage}%로 여유가 있습니다.")

    # 저장장치
    for d in data["저장장치"]["볼륨"]:
        u = d["사용률(%)"]
        name = f"저장장치 {d['드라이브']}"
        if u >= 90:
            add("위험", name,
                f"사용률 {u}%. 공간 부족 시 보안 업데이트 설치와 로그 기록이 실패할 수 있습니다.")
        elif u >= 80:
            add("주의", name, f"사용률 {u}%. 여유 공간 확보를 권장합니다.")
        else:
            add("양호", name, f"사용률 {u}%로 여유가 있습니다.")

    # 운영체제
    os_info = data["운영체제"]
    product = (os_info.get("제품명") or "").lower()
    if SYSTEM == "Windows":
        build = int(os_info.get("빌드 번호") or 0)
        if build and build < 22000:
            add("위험", "운영체제",
                "Windows 10 이하입니다. Windows 10은 2025년 10월 14일 기술 지원이 종료되어 "
                "더 이상 보안 업데이트를 받지 못합니다. Windows 11 업그레이드를 권장합니다.")
        elif build:
            add("양호", "운영체제", f"Windows 11 (빌드 {build}) 으로 지원되는 버전입니다.")
        last = os_info.get("_last_update_date")
        if last:
            days = (datetime.date.today() - datetime.date.fromisoformat(last)).days
            if days > 60:
                add("위험", "보안 업데이트", f"마지막 업데이트 후 {days}일 경과. Windows Update를 즉시 실행하세요.")
            elif days > 30:
                add("주의", "보안 업데이트", f"마지막 업데이트 후 {days}일 경과. 업데이트 확인을 권장합니다.")
            else:
                add("양호", "보안 업데이트", f"마지막 업데이트 후 {days}일 경과로 최신 상태에 가깝습니다.")
    elif product:
        add("참고", "운영체제", f"{os_info['제품명']} - 배포판 지원 기간과 업데이트 여부를 확인하세요.")

    # GPU 드라이버
    for g in data["GPU"]:
        date = g.get("드라이버 날짜")
        if not date:
            continue
        days = (datetime.date.today() - datetime.date.fromisoformat(date)).days
        if days > 365:
            add("주의", f"GPU 드라이버 ({g['이름']})",
                f"드라이버가 {days // 30}개월 전 버전입니다. 드라이버 취약점 패치를 위해 업데이트를 권장합니다.")
        else:
            add("양호", f"GPU 드라이버 ({g['이름']})", "1년 이내의 드라이버입니다.")

    # 가동 시간
    sec = data["시스템 가동 시간"].get("_seconds")
    if sec is not None:
        days = sec / 86400
        if days >= 14:
            add("위험", "시스템 가동 시간",
                f"{days:.0f}일째 재부팅하지 않았습니다. 설치된 업데이트가 적용되지 않았을 수 있으니 재부팅하세요.")
        elif days >= 7:
            add("주의", "시스템 가동 시간",
                f"{days:.0f}일째 가동 중입니다. 업데이트 적용을 위해 재부팅을 권장합니다.")
        else:
            add("양호", "시스템 가동 시간", f"{days:.1f}일째 가동 중으로 정상입니다.")

    return results


# ---------------------------------------------------------------------------
# 출력 및 저장
# ---------------------------------------------------------------------------
SECTIONS = [
    ("CPU", "CPU 모델 및 코어 수", "CPU 구조", "시스템 환경 식별"),
    ("CPU 아키텍처", "CPU 아키텍처", "명령어 집합", "프로그램 실행 환경 분석"),
    ("RAM", "RAM 용량 및 사용량", "주기억장치", "시스템 자원 모니터링"),
    ("저장장치", "저장장치 용량", "보조기억장치", "저장장치 관리"),
    ("운영체제", "운영체제 정보", "시스템 소프트웨어", "보안 업데이트 관리"),
    ("GPU", "GPU 정보", "그래픽 처리 장치", "시스템 구성 분석"),
    ("시스템 가동 시간", "시스템 가동 시간", "운영체제 관리", "시스템 상태 점검"),
]


def collect_all():

    return {
        "CPU": get_cpu_info(),
        "CPU 아키텍처": get_arch_info(),
        "RAM": get_memory_info(),
        "저장장치": get_disk_info(),
        "운영체제": get_os_info(),
        "GPU": get_gpu_info(),
        "시스템 가동 시간": get_uptime_info(),
    }


def print_dict(d, indent="   "):
    lines = []
    for k, v in d.items():
        if k.startswith("_"):  # 내부 계산용 값은 숨김
            continue
        lines.append(f"{indent}- {k}: {v}")
    return lines


def build_report(data, analysis):
    line = "=" * 64
    out = [line, " 컴퓨터 하드웨어 정보 수집 및 시스템 보안 분석 보고서",
           f" 작성 시각: {datetime.datetime.now():%Y-%m-%d %H:%M:%S}", line]

    for i, (key, title, subject, security) in enumerate(SECTIONS, 1):
        out.append(f"\n[{i}] {title}")
        out.append(f"   (교과 연계: {subject} | 정보보안 연계: {security})")
        value = data[key]
        if key == "저장장치":
            for v in value["볼륨"]:
                out.append(f"   - {v['드라이브']}  전체 {v['전체']} / 사용 {v['사용']} / "
                           f"남음 {v['남은 공간']} ({v['사용률(%)']}%)")
            for p in value["물리 디스크"]:
                out.append(f"   - 물리 디스크: {p['이름']} [{p['종류']}] {p['크기']}")
        elif key == "GPU":
            for g in value:
                out.extend(print_dict(g))
                out.append("")
            if out[-1] == "":
                out.pop()
        else:
            out.extend(print_dict(value))

    out.append("\n" + line)
    out.append(" 보안 분석 결과")
    out.append(line)
    for r in analysis:
        out.append(f" [{r['판정']}] {r['항목']}")
        out.append(f"        {r['내용']}")

    counts = {lvl: sum(r["판정"] == lvl for r in analysis) for lvl in ("양호", "주의", "위험")}
    out.append("\n" + line)
    out.append(f" 요약: 양호 {counts['양호']}건 / 주의 {counts['주의']}건 / 위험 {counts['위험']}건")
    out.append(line)
    return "\n".join(out)


def clean_for_json(obj):
    if isinstance(obj, dict):
        return {k: clean_for_json(v) for k, v in obj.items() if not k.startswith("_")}
    if isinstance(obj, list):
        return [clean_for_json(v) for v in obj]
    return obj


def save_report(data, analysis, report):
    """텍스트 보고서와 JSON 데이터를 reports 폴더에 저장하고 경로를 돌려준다."""
    out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    txt_path = os.path.join(out_dir, f"report_{stamp}.txt")
    json_path = os.path.join(out_dir, f"report_{stamp}.json")
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write(report)
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({"수집 정보": clean_for_json(data), "보안 분석": analysis},
                  f, ensure_ascii=False, indent=2)
    return txt_path, json_path


def main():
    print("정보를 수집하는 중입니다...\n")
    data = collect_all()
    analysis = analyze_security(data)
    report = build_report(data, analysis)
    print(report)

    # 결과 파일 저장 (텍스트 보고서 + JSON 데이터)
    txt_path, json_path = save_report(data, analysis, report)
    print(f"\n보고서 저장: {txt_path}")
    print(f"데이터 저장: {json_path}")


if __name__ == "__main__":
    main()
