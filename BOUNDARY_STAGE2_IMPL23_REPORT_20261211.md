# Retryloom 段2 impl23 報告 — design4 Slice U5-C1

## 結論

U5研究reader v2の合成受入までを実施した。専用テストは **165 passed**。これは合成reader・artifact再検証の範囲に限る。native library／実host targetは呼び出していない。`ready=false`、production gate閉鎖、段2全体・mode qualification・deployment採用BLOCKED、段1受入・Step 5・release・live replay BLOCKED／未実施を維持する。

## 変更

- `src/retryloom/replay/u5_research.py`
  - 再構築error診断のcount・observed・rebuilt_rawをdesign4 §4.2の`{present, value}`形式へ統一し、validatorも閉じたschemaとして検査する。
  - 再構築比較診断のoperationを`compare`に統一し、比較不一致ではAPI return/errnoを記録しない。
  - A0/A1参照との不一致をcount_checkより先に検出し、正しい参照不一致理由を返す。
  - ACL／permission flagset取得失敗またはNULL pointer時にclear/setを続行せず、実call結果を診断へ保持する。flag追加とACE entry-flagのgetter/clear/add/setter失敗も実operation名で記録する。
  - 先行失敗を主原因として保ちつつ、返却値／例外のACL解放失敗もfindingまたは例外chain/noteに残す。qualifier解放のerrnoはその解放call由来で記録する。
- `tests/test_u5_research.py`
  - `FakeAcl`にraw fixtureを明示できる引数を追加し、A1参照bytesを使う既存合成caseを復旧した。
  - 既存caseでerror診断presence wrapper、比較不一致のAPI値省略、flagset取得失敗／NULL pointer、permission-set NULL-successとoperation帰属、ACL／ACE flag操作の失敗帰属、複数cleanup失敗、qualifier cleanup errno、部分列挙、同数field/order差、1／128 ACE境界、129 ACE拒否、raw保持、v2 artifact再検証を検査する。

collector、qualification graph、registration、production配線、A3 absence契約、error 42 raw記録は変更していない。

## 検証

検証: `cd /Users/hiroeharuto/試作品/reflex && .venv/bin/python -m pytest tests/test_u5_research.py -q` → **165 passed in 0.87s**。テストは合成adapterのみで実行し、native library／実host targetは呼んでいない。

合成end-to-endの研究出力保存・JSON／TSV／raw検証と、保存JSONのACE値から新しいworking ACLを再構築してraw bytesを照合する経路を専用テストで通した。比較不一致に架空のreturn/errnoが含まれないこと、flagset／permission-set取得の失敗／NULL pointer時に後続操作を実行しないこと、先行失敗時も返却値／例外のcleanup失敗と追加cleanup失敗をfinding・exception chain/noteへ残すこと、ACL／ACE flagの実operation名を診断することを合成adapterで検査した。qualifier freeのerrno伝播もstub adapterとfakeで確認した。初回の変更後検証では10 failed／129 passedだった。指摘箇所を修正した後、全165件が通過した。

## 完了境界・維持事項

- v4研究reader・合成試験: **PASS（合成限定）**。
- native参照の開始前検査・実host readonly観測・mode qualification: **未実施／BLOCKED**。
- deployment採用: **BLOCKED／未採用**。
- 段1受入・Step 5・release・live replay: **BLOCKED／未実施**。
- dispatch、認証接触・転送、課金、保存リセ消費、削除・原本上書き、公開、個人情報開示、pin/manifest/approval作成・採用、registration有効化、layout作成、commit・push: **未実施**。

実hostでのABI支持、filesystem上のACL意味、A3固定recipeによるnative参照値、およびqualificationはこの合成受入から推定しない。
