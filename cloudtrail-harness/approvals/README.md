# 채점용 케이스 실행 승인

채점용(`--split test`) 케이스는 사용자가 승인 파일을 만든 뒤에만 실행된다. 파일이 없거나 안의 `freeze_digest`가 현재 `freeze/digest.txt`와 다르면 러너는 종료 코드 2로 멈추고 아무것도 호출하지 않는다.

## 만드는 법

1. 동결된 상태를 확인하고 digest 값을 읽는다. 값은 `freeze/digest.txt`에 한 줄로 들어 있다.

   ```
   Get-Content freeze\digest.txt
   ```

2. 이 폴더에 `test-run.json`을 만들고 아래 모양으로 채운다. `freeze_digest`에는 1번에서 읽은 값을 그대로 붙여 넣는다.

   ```json
   {
     "freeze_digest": "<freeze/digest.txt의 내용>",
     "approved_at": "YYYY-MM-DD",
     "approved_by": "이름"
   }
   ```

   러너가 읽는 것은 `freeze_digest`뿐이다. 날짜와 승인자는 기록용이다.

3. 동결 파일(`freeze/`)을 고치면 digest가 바뀐다. 그때는 승인이 무효가 되므로 1번부터 다시 한다.

## 확인

- `--estimate`는 호출을 하지 않으므로 승인 없이도 호출 수를 센다.
- 승인 없이 실행해 보면 거부되는지 볼 수 있다. 거부되면 종료 코드가 2다.
- 종료 코드: 정상 0, 한도에 걸려 중단 75, 승인 거부 2, 격리 위반 4.
