# Helm-чарты

| Чарт | Что ставит |
|---|---|
| `head` | башка: реестр нод, раздача профилей, подписки |
| `node` | наша нода в пуле: агент, Xray, релей |
| `probe` | зонд: меряет ноды оттуда, где сидят пользователи |

Values конкретного кластера живут отдельно от репозитория:

```
helm -n wingsvpn upgrade --install fed-head ./head -f <values-head.yaml>
```

Ноде нужен хост с модулем `wireguard` и один под на хост. Зонд ставится в сеть,
из которой ходят пользователи, а не рядом с башкой.

CI publishes images on pushes to main. Deploy a pinned image tag through Helm.

## Operator amnesty

Run the amnesty command with database access, for example inside a head pod
where WINGSV_FED_DSN is already configured:

```sh
wingsv-fed amnesty -id support-20261206-001 -subject user-123 -kind PORT_SCAN \
  -from 2026-12-04T21:22:00Z -to 2026-12-04T21:25:00Z \
  -actor operator-name -reason 'false positive after reviewing the evidence'
```

The interval is inclusive and must be in the past. The id identifies the audit
record: repeating the same request is safe, reusing it for another request fails.
Raw signals remain stored, but scoring and restart recovery exclude matching
signals. Heads refresh amnesties every 5 seconds; enforcement follows its normal
cycle. Other classes and future signals remain effective. Rule-generated training
labels in the interval are invalidated without replacing human decisions.

Marking a snapshot clean in the owner console also grants a durable amnesty for
findings linked to that snapshot. Other snapshots, device identity checks and
independent node reports remain effective. Older snapshots use only head findings
recorded immediately after the snapshot, scoped by class and timestamp. Human
review and the amnesty commit in one transaction. Repeating a clean review is safe;
changing a training label later does not revoke an already granted amnesty.
