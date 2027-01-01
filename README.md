# 1) main에서 PR 1~5(feat/release-pr5-v0.2.0) fast-forward 머지
git checkout main
git merge --ff-only feat/release-pr5-v0.2.0

# 2) 방금 복사한 README.md 전체로 덮어쓰기 (macOS)
pbpaste > README.md

# 3) 머지된 실제 코드와 표의 경로·필드명 일치 여부 확인
grep -rn 'DefaultAllowPaths\|/opt/nginx\|/opt/apache' internal/adapter/
grep -rn 'json:"' pkg/spec/types.go | grep -iE 'nginx|apache|systemd'

# 4) 일치 확인 후 README.md 커밋 & main push
git add README.md
git status --short
git commit -m "docs(readme): sync README with v0.2.0"
git push origin main