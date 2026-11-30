# il2cpp-to-csharp-skill

[English](README.md)

用于从 Unity IL2CPP 游戏中还原方法 C# 源码的 agent skill。输入是游戏的原生二进制，以及同一构建的 [Il2CppDumper](https://github.com/Perfare/Il2CppDumper) 输出。

它不是一键反编译器。它给 agent 提供 IL2CPP 知识、流程和工具，让 agent 一次还原一个方法，写出与原生代码行为一致的 C#。lambda、LINQ、迭代器/协程、async/UniTask 方法都能还原。证据不足的地方会明确标出来，不会去猜。

## 证据来源

IL2CPP 知识只写一份，各来源之间只是读取原生代码的方式不同。

| 来源 | 需要 |
|---|---|
| 内置的带注释反汇编（`scripts/il2cpp_asm.py`） | Python 3，`pip install capstone`。支持安卓 ARM64 `libil2cpp.so`、Windows x64 `GameAssembly.dll` |
| IDA Pro | IDA Pro + IDA MCP |
| Ghidra | Ghidra GUI 或 `analyzeHeadless` |
| 粘贴文本 | 用户从任意工具粘贴的伪 C 或汇编 |

所有来源都需要同一构建的 Il2CppDumper 输出：
- `script.json`（必需）
- `dump.cs` 或 `DummyDll/`
- `stringliteral.json`
- `il2cpp.h`

## 安装

把仓库复制到客户端 skills 根目录下，目录名用 `il2cpp-to-csharp`。必需的是 `SKILL.md`、`reference/`、`scripts/`；客户端会读 `agents/` 时也一并带上。

也可以把下面这段话发给 agent：

```text
请从 https://github.com/MetaMikuAI/il2cpp-to-csharp-skill 安装这个 skill 到当前客户端的 skills 根目录：直接 clone 到该目录下，目录名取 `il2cpp-to-csharp`。如果目标目录已存在，先问我是替换还是合并。验证最终布局，并告诉我是否需要重启或开新会话。
```

## 准备

1. 用 Il2CppDumper 处理游戏二进制和 `global-metadata.dat`，保留输出目录。
2. 选一个证据来源：
   - **没有反汇编器：** `pip install capstone`，不需要别的准备。
   - **IDA：** 打开二进制，等自动分析结束，运行 Il2CppDumper 的 `ida_with_struct_py3.py`，再启用 IDA MCP。
   - **Ghidra：** 用 `scripts/ghidra/ApplyIl2CppSymbols.java` 建工程（见 `reference/evidence-ghidra.md`）。
3. 可选：用 dnSpy 打开 `DummyDll/Assembly-CSharp.dll` 并导出为 C# 工程。skill 往这个工程里写代码时，会保留其中的特性标注。

## 用法

```text
使用 $il2cpp-to-csharp 还原 Ns.Type.Method。
二进制：<GameAssembly.dll 或 libil2cpp.so 的路径>。Il2CppDumper 输出：<目录>。
```

方法可以用名称、RVA（`0x123456`）或 VA 指定。用 IDA 或 Ghidra 时，说明哪个已就绪；用 Ghidra 还要给出工程位置、工程名和程序名。

agent 的流程是：
1. 取出方法本体，以及编译器生成的辅助方法；
2. 去掉 IL2CPP 运行时的样板代码；
3. 写出 C#；
4. 用 `scripts/reconcile.py` 对账：原生代码用到的每个托管调用、字符串和类型，都要在 C# 里有着落。

没能确定的地方会标成 `/* HOLE: ... */`。

## 示例

下面这个方法的被调方被内联了。原生代码（安卓 ARM64，由 `scripts/il2cpp_asm.py` 加注释）：

```text
4d2aec  cbz     x0, #0x4d2b08
4d2af0  ldr     w8, [x0, #0x18]
4d2af4  cmp     w8, w1
4d2af8  b.gt    #0x4d2b0c
4d2afc  str     w1, [x0, #0x20]
...
4d2b10  ldr     x0, [x0, #0x4c8]    ; System.ArgumentOutOfRangeException_TypeInfo
4d2b24  ldr     x0, [x0, #0x4d0]    ; string "value"
4d2b38  bl      #0x6366b8           ; System.ArgumentOutOfRangeException$$.ctor
4d2b40  ldr     x0, [x0, #0x4d8]    ; Method$Corpus.Bag.set_Limit()
4d2b50  bl      #0x44a7dc           ; sub_44a7dc
```

`sub_44a7dc` 接收新建的异常对象和一个 MethodInfo，并且不返回，所以它是抛异常的 helper。这段代码直接写了 `Bag` 的私有字段，抛出的异常又挂在 `Bag.set_Limit()` 名下，说明 setter 被内联了。还原结果：

```csharp
public static void SetLimit(Bag b, int n)
{
    b.Limit = n;
}
```

## 目录

```text
SKILL.md                     入口：输入、证据来源、流程、硬规则、触发表
reference/
  evidence-asm.md            如何读 scripts/il2cpp_asm.py 的输出；调用约定
  evidence-ida.md            IDA MCP 工具、命名、伪 C 噪音
  evidence-ghidra.md         Ghidra 建工程与查询
  runtime.md                 对象布局、运行时 helper、检查、异常、静态字段
  calls.md                   虚调用/接口调用/泛型共享、委托、内联、相同代码折叠
  closures-linq.md           lambda、闭包、局部函数、LINQ
  state-machines.md          迭代器、协程、async/UniTask
  values.md                  字符串、格式化、switch、枚举、常量、结构体
  output.md                  返回什么、怎么写
  step-by-step.md            单个方法的固定步骤
scripts/
  il2cpp_asm.py              单个方法的带注释反汇编（需要 capstone）
  reconcile.py               用原生证据核对还原出的 C#
  query_script_json.py       在 script.json 里查方法
  lookup_strings.py          在 stringliteral.json 里查字符串字面量
  field_offset.py            把反编译器的伪数组噪音换算成偏移
  ghidra/                    Ghidra headless 包装脚本与符号导入
agents/openai.yaml           供需要它的客户端使用的显示信息
```

## 限制

输出质量取决于模型能力，也取决于证据是否完整。内置反汇编支持 64 位 ELF（ARM64、x86-64）和 64 位 PE；32 位 ARM 或 iOS Mach-O 请用 IDA、Ghidra 或粘贴文本。还原出的代码是重建结果，使用前请对照原生代码、dump 和游戏的实际行为核对。

## 许可

MIT
