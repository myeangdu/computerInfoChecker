"""
컴퓨터 하드웨어 정보 수집 및 시스템 보안 분석 - CLI 화면

표준 라이브러리만 사용 (ANSI 색상 + 박스 문자).
실행:
  python cli_ui.py          메뉴 화면
  python cli_ui.py --all    전체 결과를 한 번에 출력하고 종료
"""

import os
import sys
import unicodedata

import computer_info_checker as checker

# ---------------------------------------------------------------------------
# 터미널 설정
# ---------------------------------------------------------------------------
if os.name == "nt":
    os.system("")  # Windows 콘솔에서 ANSI 색상 코드 활성화
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
MAGENTA = "\033[95m"
CYAN = "\033[96m"
WHITE = "\033[97m"

WIDTH = 72  # 박스 전체 폭(칸)

LEVEL_COLOR = {"양호": GREEN, "주의": YELLOW, "위험": RED, "참고": CYAN}
LEVEL_ICON = {"양호": "●", "주의": "▲", "위험": "■", "참고": "○"}


# ---------------------------------------------------------------------------
# 화면 그리기 도우미
# ---------------------------------------------------------------------------
def strip_ansi(text):
    out, skip = [], False
    for ch in text:
        if ch == "\033":
            skip = True
        elif skip and ch == "m":
            skip = False
        elif not skip:
            out.append(ch)
    return "".join(out)


def disp_width(text):
    """한글처럼 2칸을 차지하는 글자를 고려한 화면상 폭."""
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1
               for c in strip_ansi(text))


def pad(text, width):
    return text + " " * max(0, width - disp_width(text))


def wrap(text, width):
    """화면 폭 기준으로 줄바꿈."""
    lines, cur = [], ""
    for word in text.split(" "):
        cand = word if not cur else cur + " " + word
        if disp_width(cand) <= width:
            cur = cand
        else:
            if cur:
                lines.append(cur)
            while disp_width(word) > width:  # 아주 긴 단어는 강제로 자름
                cut = ""
                for ch in word:
                    if disp_width(cut + ch) > width:
                        break
                    cut += ch
                lines.append(cut)
                word = word[len(cut):]
            cur = word
    if cur:
        lines.append(cur)
    return lines or [""]


def box(title, lines, color=CYAN):
    inner = WIDTH - 4
    print(f"{color}┌─ {BOLD}{title}{RESET}{color} " + "─" * max(0, WIDTH - 5 - disp_width(title)) + f"┐{RESET}")
    for line in lines:
        print(f"{color}│{RESET} {pad(line, inner)} {color}│{RESET}")
    print(f"{color}└" + "─" * (WIDTH - 2) + f"┘{RESET}")


def bar(percent, width=30):
    """사용률 막대 그래프. 75% 이상 노랑, 90% 이상 빨강."""
    if not isinstance(percent, (int, float)):
        return ""
    filled = round(width * min(percent, 100) / 100)
    color = RED if percent >= 90 else YELLOW if percent >= 75 else GREEN
    return f"{color}{'█' * filled}{DIM}{'░' * (width - filled)}{RESET} {color}{percent:5.1f}%{RESET}"


def kv(key, value, key_width=26):
    return f"{DIM}{pad(key, key_width)}{RESET}{value}"


def tag_line(subject, security):
    return f"{BLUE}[교과] {subject}{RESET}   {MAGENTA}[보안] {security}{RESET}"


def clear():
    os.system("cls" if os.name == "nt" else "clear")


# ---------------------------------------------------------------------------
# 각 항목 화면
# ---------------------------------------------------------------------------
def section_lines(key, data):
    value = data[key]
    lines = []
    if key == "RAM":
        for k, v in value.items():
            if k != "사용률(%)":
                lines.append(kv(k, str(v)))
        lines.append(kv("사용률", bar(value.get("사용률(%)"))))
    elif key == "저장장치":
        for v in value["볼륨"]:
            lines.append(f"{BOLD}{v['드라이브']}{RESET}  전체 {v['전체']} · 사용 {v['사용']} · 남음 {v['남은 공간']}")
            lines.append("   " + bar(v["사용률(%)"]))
        for p in value["물리 디스크"]:
            lines.append(kv("물리 디스크", f"{p['이름']} [{p['종류']}] {p['크기']}"))
    elif key == "GPU":
        for i, g in enumerate(value):
            if i:
                lines.append(f"{DIM}" + "·" * (WIDTH - 4) + f"{RESET}")
            for k, v in g.items():
                lines.append(kv(k, str(v)))
    else:
        for k, v in value.items():
            if k.startswith("_"):
                continue
            if k == "CPU 사용률(%)":
                lines.append(kv("CPU 사용률", bar(v) or f"{DIM}{v}{RESET}"))
            else:
                lines.append(kv(k, str(v)))

    # 값이 너무 길면 박스 안에서 줄바꿈
    result = []
    for line in lines:
        if disp_width(line) > WIDTH - 4:
            result.extend(wrap(line, WIDTH - 4))
        else:
            result.append(line)
    return result


def show_section(index, data):
    key, title, subject, security = checker.SECTIONS[index]
    box(f"[{index + 1}] {title}", [tag_line(subject, security), ""] + section_lines(key, data))


def show_security(analysis):
    counts = {lvl: sum(r["판정"] == lvl for r in analysis) for lvl in ("양호", "주의", "위험")}
    summary = "   ".join(
        f"{LEVEL_COLOR[l]}{BOLD}{LEVEL_ICON[l]} {l} {counts[l]}건{RESET}" for l in counts)

    total = sum(counts.values()) or 1
    score = round((counts["양호"] * 100 + counts["주의"] * 50) / total)
    score_color = GREEN if score >= 80 else YELLOW if score >= 60 else RED

    lines = [summary, kv("보안 점수", f"{score_color}{BOLD}{score}점{RESET} / 100"), ""]
    for r in analysis:
        c = LEVEL_COLOR.get(r["판정"], WHITE)
        lines.append(f"{c}{BOLD}{LEVEL_ICON.get(r['판정'], '-')} [{r['판정']}]{RESET} {BOLD}{r['항목']}{RESET}")
        for w in wrap(r["내용"], WIDTH - 10):
            lines.append(f"      {w}")
    box("보안 분석 결과", lines, color=YELLOW)


def show_header():
    title = "컴퓨터 하드웨어 정보 수집 및 시스템 보안 분석"
    print(f"{BOLD}{CYAN}╔" + "═" * (WIDTH - 2) + "╗")
    print("║" + pad(" " * ((WIDTH - 2 - disp_width(title)) // 2) + title, WIDTH - 2) + "║")
    print("╚" + "═" * (WIDTH - 2) + f"╝{RESET}")


def collect():
    print(f"{CYAN}⏳ 하드웨어 정보를 수집하는 중입니다... (몇 초 걸려요){RESET}")
    data = checker.collect_all()
    return data, checker.analyze_security(data)


MENU = [
    ("1", "CPU 모델 및 코어 수"),
    ("2", "CPU 아키텍처"),
    ("3", "RAM 용량 및 사용량"),
    ("4", "저장장치 용량"),
    ("5", "운영체제 정보"),
    ("6", "GPU 정보"),
    ("7", "시스템 가동 시간"),
    ("8", "보안 분석 결과"),
    ("A", "전체 보기"),
    ("S", "보고서 파일로 저장"),
    ("R", "정보 다시 수집"),
    ("Q", "종료"),
]


def show_menu(status=""):
    clear()
    show_header()
    print()
    for i in range(0, len(MENU), 2):
        row = ""
        for k, label in MENU[i:i + 2]:
            row += pad(f"  {YELLOW}{BOLD}[{k}]{RESET} {label}", 36)
        print(row)
    print()
    if status:
        print(status)


def show_all(data, analysis):
    show_header()
    for i in range(len(checker.SECTIONS)):
        show_section(i, data)
    show_security(analysis)


def main():
    if "--all" in sys.argv:
        data, analysis = collect()
        show_all(data, analysis)
        return

    clear()
    show_header()
    data, analysis = collect()
    status = f"{GREEN}✔ 수집 완료{RESET}"

    while True:
        show_menu(status)
        status = ""
        try:
            choice = input(f"{BOLD}메뉴를 선택하세요 ▶ {RESET}").strip().upper()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if choice == "Q":
            break
        if choice == "R":
            data, analysis = collect()
            status = f"{GREEN}✔ 다시 수집했습니다{RESET}"
            continue
        if choice == "S":
            report = checker.build_report(data, analysis)
            txt, js = checker.save_report(data, analysis, report)
            status = f"{GREEN}✔ 저장 완료{RESET}\n  {txt}\n  {js}"
            continue

        clear()
        if choice in "1234567" and len(choice) == 1:
            show_section(int(choice) - 1, data)
        elif choice == "8":
            show_security(analysis)
        elif choice == "A":
            show_all(data, analysis)
        else:
            status = f"{RED}✘ 메뉴에 없는 번호입니다{RESET}"
            continue
        try:
            input(f"\n{DIM}Enter를 누르면 메뉴로 돌아갑니다...{RESET}")
        except (EOFError, KeyboardInterrupt):
            break

    print(f"{CYAN}프로그램을 종료합니다.{RESET}")


if __name__ == "__main__":
    main()
