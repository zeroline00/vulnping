# vulnping

[English](README.md)

**내 컴퓨터에 실제로 설치된 것**이 악용 중이거나, 악성이거나, 심각할 때 알려 줍니다.

홈 폴더 프로젝트의 의존성, Homebrew, macOS 버전, 일부 앱을 스스로 찾아 공개 자료와 대조하고 한 번만 알립니다.
서버·계정·외부 라이브러리가 없고, 감시 목록을 손으로 적지 않아도 됩니다.

아무도 공개하지 않은 제로데이는 미리 알 수 없습니다. "공개되거나 악용이 확인된 때"부터 "내 컴퓨터에 있다는 것을
아는 때"까지를 줄여 주는 도구입니다.

## 시작

Python 3.11 이상과 [uv](https://docs.astral.sh/uv/)가 필요합니다.

```sh
uv tool install git+https://github.com/zeroline00/vulnping
vulnping check --dry-run          # 검사만 하고 보내지 않음
vulnping show CVE-2026-12345      # 이 취약점이 나에게 해당하는지
```

## 알림 기준

| 등급 | 기준 | 발송 |
|---|---|---|
| 악용 중 | CISA KEV 등재, 또는 빠진 macOS 업데이트에 악용 언급 | 즉시 |
| 악성 패키지 | `MAL-` 권고 또는 CWE-506 | 즉시 |
| 심각 | CRITICAL, 또는 HIGH 이면서 EPSS 10% 이상 | 즉시 |
| 그 외 | 나머지 | 새 항목이 있을 때 하루 1회 요약 |

같은 항목은 한 번만 알리고 등급이 오르면 다시 알립니다. 자료를 24시간 넘게 받지 못하면 그 사실도 알립니다.

## 설정

`~/.config/vulnping/config.toml`

```toml
notify_command = ["python3", "/path/to/notify_telegram.py"]  # 메시지를 표준 입력으로 받음
lang = "ko"
digest_hour = 9
roots = ["~", "~/.npm/_npx"]   # 바탕화면·문서·다운로드는 여기에 적어야 검사
exclude = ["my-private-package"]
```

알림·정기 실행 예시는 [examples/](examples/)에 있습니다. `ack` 는 확인한 항목을 숨기고, `status` 는 자료별 마지막
성공 시각을 보여 줍니다.

## 밖으로 나가는 정보

공개 패키지의 이름·버전은 OSV.dev, 취약점 번호는 FIRST EPSS 로 보냅니다. 프로젝트 이름과 경로는 보내지 않습니다.
알림은 직접 지정한 명령으로만 가며 프로젝트 폴더 이름이 들어갑니다.

## 다루지 않는 것

Gradle·Maven·Go·Rust·컨테이너, KEV 에 없는 앱 취약점. 필요하면
[osv-scanner](https://github.com/google/osv-scanner), 감시 목록 방식의
[kemal-arslan/patchbell](https://github.com/kemal-arslan/patchbell), [OpenCVE](https://github.com/opencve/opencve)를 보세요.

MIT
