# Route NAS · 项目说明

> 跑在运营商光猫上的轻量照片 / 视频备份服务。数据存在 U 盘里，手机浏览器打开即用，不上云、不装 App。
>
> 界面品牌名：**暖石影像**；项目 / 文件夹名：**Route NAS**；二进制与服务名仍为 `photobak`（历史原因，未改名）。

---

## 1. 这是什么

一个**单文件 Go 服务**，交叉编译成 ARM 静态二进制，直接跑在光猫（Linux 4.1.25，armv7l / Cortex-A9）上：

- 前端是一张内嵌的 HTML 单页（`go:embed`），不需要 Node、不需要数据库；
- 所有数据都在 U 盘：原图 / 视频、缩略图、回收站、配置、上传记录；
- 只在局域网提供访问（默认 `http://192.168.1.1:8088`），不暴露公网；
- 设计目标是在**单核、低内存、慢 U 盘**的环境下稳定工作，并且尽量不抢光猫语音 / IPTV 的资源。

---

## 2. 主要功能

| 模块 | 能力 |
|---|---|
| 上传 | 2MB 分片、断点续传、失败自动重试、按拍摄日期归档、暂停 / 继续 |
| 增量备份 | 按「文件名 + 大小」跳过已备份文件；管理员全局开关 |
| 相册 | 搜索、照片/视频筛选、**年 / 月下拉选择**、排序、网格密度、懒加载、缩略图 |
| 查看器 | 全屏预览、缩放拖动、视频播放、下载原图 |
| 删除 | 多选删除 → 回收站；可恢复 / 彻底删除 / 清空；回收站也有预览图 |
| **私密相册** | 独立入口（相册下方）；管理员多选「移入私密相册」，或在上传页勾选「上传到私密相册」直接上传；存到 `.private/`，普通账号看不到、也读不到原图与预览图；可移出或彻底删除 |
| 上传记录 | 逐条记录（含跳过、失败）、按账号/类型/搜索筛选、点击回看、清理 |
| 全局设置 | 上传/下载限速、低速模式、增量备份、定时清理、缩略图重建 |
| 运维 | 在线更新 / 回滚、设备详情（CPU、内存、磁盘、负载、运行时长） |
| 账号 | `user` / `admin` 两种角色，管理类操作仅管理员 |

---

## 3. 技术架构

- **语言**：Go 1.16，无第三方依赖
- **编译**：`CGO_ENABLED=0`、`GOOS=linux`、`GOARCH=arm`、`GOARM=5`、`-tags purego`
  （规避厂商内核上的 `Illegal instruction`）
- **HTTP**：标准库 `net/http`；前端由 `go:embed` 打进二进制
- **单核优化**：
  - `GOMAXPROCS=1`、`GOGC=150`、`nice -n 10`
  - 媒体传输并发闸门 **4**
  - 128KB 拷贝缓冲池，减少系统调用
  - `/api/list` 结果缓存 5 秒
- **缩略图**：由**浏览器 canvas 生成**（照片缩到 320px、视频抽一帧），服务端只负责存取，**光猫不解码、不转码**
- **会话**：HMAC-SHA256 签名 token，有效期 7 天；支持请求头 `X-Session` 或查询参数 `s`
  （`<img>` / `<video>` 不能带自定义头）
- **路径安全**：所有媒体路径限制在归档根目录内，拒绝 `..`、绝对路径和隐藏目录

---

## 4. 目录结构

```
Route NAS/
├── main.go                后端全部逻辑（HTTP、上传、相册、回收站、设置、更新、清理）
├── disk_linux.go          statfs 读取磁盘容量（Linux）
├── disk_other.go          非 Linux 平台桩实现
├── go.mod                 module photobak, go 1.16
├── web/
│   └── index.html         单页前端（构建时内嵌进二进制）
├── build.sh               交叉编译脚本（ARMv5 静态二进制）
├── start.sh               光猫启动脚本（nice / GOMAXPROCS / GOGC、端口探测）
├── S99photobak            开机自启：init.d 入口 + crond 看门狗
├── install-autostart.sh   一次性安装自启到 /etc/init.d
├── push.py                HTTP 热更新：上传新二进制 → 校验 → 备份 → 替换 → 重启
└── dist/                  部署产物（二进制 + 上述脚本 + crontabs/root）
```

---

## 5. 部署与运行（光猫侧）

| 项 | 路径 / 值 |
|---|---|
| 程序目录 | `/mnt/usb1_1/.nas/` |
| 媒体归档 | `/mnt/usb1_1/Pictures/` |
| 监听地址 | `192.168.1.1:8088` |
| 运行日志 | `/var/photobak.log`（tmpfs，避免磨损 flash） |

**首次部署**

1. 把 `dist/` 里的内容拷到 U 盘的 `.nas/` 目录；
2. 在光猫上以 root 执行：`sh /mnt/usb1_1/.nas/install-autostart.sh`；
3. 重启或等待看门狗拉起，浏览器访问 `http://192.168.1.1:8088`。

**后续更新**

```sh
python push.py dist/photobak --pass '<管理员密码>'
```

推送脚本会校验 ELF、用 `-version` 试跑、备份旧二进制、替换并触发重启。

**账号覆盖（可选）**：在 `.nas/users.json` 放置账号列表即可，无需改脚本。
首次部署后请立即修改内置账号密码。

---

## 6. 本地构建

需要 Go 1.16+：

```sh
cd "Route NAS"
sh build.sh
# 产物：Route NAS/photobak
```

等价的交叉编译命令：

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=5 \
  go build -tags purego -trimpath -ldflags="-s -w" -o dist/photobak .
```

---

## 7. 存储布局（U 盘）

```
/mnt/usb1_1/
├── Pictures/                        媒体归档根目录
│   ├── 2026/11/05/IMG_0001.jpg      原图（按 年/月/日 归档）
│   ├── .thumbs/2026/11/05/IMG_0001.jpg   缩略图（JPEG，镜像相对路径）
│   ├── .trash/2026/11/05/IMG_0001.jpg    回收站（保留相对路径，便于恢复）
│   ├── .private/2026/11/05/IMG_0001.jpg  私密相册（仅管理员可见）
│   └── .uploading/                  上传中的 .part 分片
└── .nas/
    ├── photobak                     二进制
    ├── settings.json                全局设置
    ├── history.jsonl                上传记录（最多 500 行，自动轮转）
    ├── secret                       会话签名密钥
    └── users.json                   账号（可选）
```

> 以 `.` 开头的目录不会被相册扫描，也不会通过媒体接口暴露。

---

## 8. API 一览

| 分组 | 接口 |
|---|---|
| 认证 | `POST /api/login`、`GET /api/status` |
| 上传 | `POST /api/init`（可带 `vault:true` 直接存入私密相册，仅管理员）、`PUT /api/chunk`、`POST /api/finish` |
| 浏览 | `GET /api/list`、`GET /api/media`、`GET /api/thumb` |
| 删除 / 回收站 | `POST /api/delete`、`POST /api/delete-batch`、`GET /api/trash`、`POST /api/trash-restore`、`POST /api/trash-delete`、`POST /api/trash-empty` |
| 私密相册（仅管理员） | `GET /api/vault`、`POST /api/vault-move`、`POST /api/vault-restore`、`POST /api/vault-delete`；原图需 `GET /api/media?f=…&vault=1` |
| 记录 | `GET /api/history`、`POST /api/history-event`、`POST /api/history-clear` |
| 设置 | `GET/POST /api/settings`、`GET /api/upload-policy`、`POST /api/cleanup` |
| 维护 | `GET /api/version`、`POST /api/update`、`POST /api/restart`、`POST /api/rollback`、`GET /api/system` |

---

## 9. 全局设置项

| 字段 | 说明 | 默认 |
|---|---|---|
| `uploadLimitKBs` | 上传限速（KB/s，0=不限） | 0 |
| `downloadLimitKBs` | 下载限速（KB/s，0=不限） | 0 |
| `skipExisting` | 增量备份：跳过已存在文件 | 开启 |
| `slowMode` | 低速模式：每 2MB 分片间停 150ms | 关闭 |
| `cleanEnabled` | 定时清理总开关 | 开启 |
| `cleanIntervalDays` | 清理周期（1–30 天，每天检查） | 1 |
| `cleanDays` | 文件保留天数（7–365） | 30 |
| `cleanHistory` | 清理过期上传记录 | 开启 |
| `cleanParts` | 清理 `.part` 残留分片 | 开启 |
| `cleanTmp` | 清理 `.new` / `.tmp` 临时文件 | 开启 |
| `cleanBackups` | 清理旧程序备份 `.bak` | 关闭 |
| `cleanTrash` | 清理回收站超期文件 | 关闭 |

清理逻辑：**每天检查一次**；周期到期才扫描；**没有任何可清理内容时不执行删除**；定时清理只删超过 `cleanDays` 的内容。

「立即清理」（`POST /api/cleanup`）是手动执行：**直接删除已勾选的项目，不受保留天数与总开关限制**
（回收站与 `.bak` 会一并清空，删除后不可恢复），但会跳过 10 分钟内仍在写入的 `.part` 分片，
避免打断正在进行的上传。返回 `days` 为当前保留天数，`young` 为「存在但未超期」的数量（手动执行时恒为 0）。

---

## 10. 性能与 CPU 设计

- 手机原图通常 **4–8MB/张**，直接拿原图当缩略图会让一屏加载几十 MB、并拖垮单核 CPU。
- 因此相册只加载 **~320px、20–35KB 的缩略图**，流量下降约两个数量级；点开查看器才加载原图。
- 缩略图与视频封面**由上传设备的浏览器生成**，光猫只做文件存取，CPU 成本接近零。
- 服务端仍有 **4 路媒体并发闸门** 与**全局限速**，防止一次性打满单核。
- 加载器带「代次（generation）」与 4–6 秒超时兜底，任何异常加载都不会永久占住并发名额。

---

## 11. 安全说明

- 会话 token 由 HMAC-SHA256 签名，服务端不存 session 表；
- 媒体 / 缩略图路径经过 `resolveMedia` / `thumbPath` 校验，拒绝路径穿越与隐藏目录；
- 管理类接口（设置、记录、回收站、私密相册、更新、清理）仅 `admin` 可调用；
- 私密相册：文件在 `.private/`（相册遍历跳过）；原图必须带 `vault=1` 且为管理员才返回，
  非管理员请求该路径得到 404、带 `vault=1` 得到 403；其缩略图对非管理员同样返回 404；
  上传接口 `vault:true` 同样只接受管理员会话；
- 单文件上限 4GB（FAT32 限制）；
- 仅监听局域网地址，默认不对公网开放。

---

## 12. 已知限制

- FAT32 单文件最大 4GB，超出会被拒绝；
- HEIC、MKV、AVI 等格式浏览器可能无法预览 / 抽帧，可下载原文件；
- 极少数编码的视频可能生成封面失败，相册会回退为占位；
- 光猫的 load average 可能长期偏高（大量 D 状态 I/O 任务计入负载），
  判断是否健康应看 **CPU 使用率与可用内存**，而不是单看 load；
- 彻底删除后 `.thumbs` / `.trash` 里可能留下极小的孤儿文件，暂未自动回收
  （删除与清空回收站时会同步清理对应缩略图，仅历史遗留文件可能有残留）；
- 私密相册只按角色保护，**没有独立密码**：知道 admin 密码的人就能看到；
  需要更强隔离可以再加一层 PIN。

---

## 13. 版本

当前：**2026-11-06.12**

| 版本 | 主要变更 |
|---|---|
| `.4` | 全新「暖石影像」界面、管理面板（设备/更新/记录/回收站/设置）、筛选、回收站、CPU 保护 |
| `.5` | 清理周期 1–30 天、每日检查、无可清理项不删除；限速增加 10 MB/s；视频首帧预览 |
| `.6` | 修复「进设置再回相册预览全空」；「跳过已备份」移入管理员设置 |
| `.7` | 「低速模式」移入管理员设置；改进移动端视频首帧 |
| `.8` | 并发 4；浏览器生成缩略图 / 视频封面；`/api/thumb`；老图一键重建 |
| `.9` | 月份筛选改为「年 / 月」下拉；回收站显示预览图；**私密相册**（仅管理员）；清理报告计数修正 |
| `.10` | 设备详情新增「本程序占用 / 协程数」（读 `/proc/self/statm`，不触发 GC 停顿） |
| `.11` | 「立即清理」说明保留期规则与未清理数量、不再受总开关限制；`/api/cleanup` 返回 `young` / `days` |
| `.12` | 私密相册独立入口（相册下方）+ 支持直接上传到私密相册；「立即清理」改为立即删除勾选项目（不受保留天数）；管理员密码更新 |

---

## 14. 测试

开发机上有一份端到端测试脚本（位于项目目录之外的 `.toolchain/test_upload.py`），覆盖：

- 分片上传、断点续传、重复检测、路径穿越
- 回收站恢复 / 彻底删除 / 清空
- 上传记录筛选与清理
- 全局设置读写、限速、定时清理、无可清理项不删除
- 缩略图存取、鉴权、非法格式与越界拦截
- 回收站预览（`thumb` 标记、缩略图可读、恢复后仍可读）
- 私密相册（仅管理员可列、移入/移出、普通用户读不到原图与缩略图）
- 角色权限（普通用户 / 管理员）

运行：`python .toolchain/test_upload.py`，全部通过会输出 `ALL_TESTS_PASSED`（当前 119 项）。
