# Synapse Runtime (`synapse-runtime`)

마이크로 샌드박스 VM(`runtime`), 자가치유 슈퍼바이저(`runner`), 신경망 이벤트 버스(`bus`), 분산 볼트 동기화(`mesh`), `.sn` 제어언어(`sn`), 런타임 가드/불변량 검증기(`guard`/`verifier`), CDP 브라우저 드라이버(`browser`)를 하나로 통합한 코어 런타임입니다.

## 서브모듈 구조
- `src/bus` · `src/mesh` · `src/runner` · `src/sn` (+ `native/` Rust FFI) · `src/guard` · `src/verifier` · `src/browser` · `src/deploy` · `src/mcp`

## 실행 및 테스트
```bash
bun install
bun test
```
