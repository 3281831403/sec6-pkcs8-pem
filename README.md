sec6-pkcs8-pem
================

支持：『客户传了 PEM 装甲的 PKCS#8 私钥，其中明明是加密的，导入却成功；同一把密钥两次报的 key_size 还不一样，截断的文件也过了。』研发：入口只认恰好一个 PEM 块，标签精确 PRIVATE KEY，加密私钥、传统 RSA/EC 私钥与其它标签一律拒绝；块外只许空行，正文行非空、不超 64 字符、仅 base64 字符，等号只在末尾且至多两个，总长为 4 的倍数，多余字符、空行、行内空白都报错。解码须为 DER 的 PrivateKeyInfo，外层 SEQUENCE，长度取最简形式（短形式够用不得用长形式，长形式不得带冗余前导零），结束后不得有余字节；version 仅 0 或 1；algorithm 为 OID，只准 1.2.840.113549.1.1.1（RSA，参数缺省或 NULL）与 1.2.840.10045.2.1（EC，命名曲线 OID 仅 P-256、P-384、P-521）；OID 最简弧编码，禁冗余前导字节与截断；RSA 内层 RSAPrivateKey 九个整数、version 0、模数不少于 2048 位、公开指数为不小于 3 的奇数；EC 内层 ECPrivateKey version 1，标量字节数等于域宽，曲线参数与外层一致；属性集仅 version 1 允许，同 OID 不重复。返回 version、algorithm、oid、curve、key_size、key、attributes，key 为原样八位串，key_size 以比特计。同一输入结果恒同，异常统一抛取值错误，且不改输入。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |