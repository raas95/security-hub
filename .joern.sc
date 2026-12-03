// Custom Joern v4 CPG Interprocedural Taint-Flow Rules (JS/TS/Node.js & Python)
// Executed via: JOERN_CPG_TARGET=/path/to/src joern --script .joern.sc

@main def main(): Unit = {
  val targetDir = sys.env.getOrElse("JOERN_CPG_TARGET", "").trim
  if (targetDir.isEmpty) return

  importCode(targetDir)
  if (!project.appliedOverlays.contains("ossdataflow")) {
    run.ossdataflow
  }

  // Sources: user-controlled HTTP request properties (Express/Node.js & Flask/FastAPI/Django)
  val sources = cpg.call
    .code(".*\\b(req|request)\\.(query|body|params|headers|cookies|args|form|values|GET|POST)\\b.*")
    .l

  if (sources.isEmpty) return

  case class TaintRule(
    id: String,
    score: String,
    title: String,
    sinks: List[io.shiftleft.codepropertygraph.generated.nodes.Expression]
  )

  val rules = List(
    TaintRule(
      id = "custom.joern.taint.sql-injection",
      score = "9.0",
      title = "SQL Injection: untrusted user input flows into SQL query argument without parameterization.",
      // Check only argument 1 (the SQL query string) so bind parameters in argument 2 do not cause false positives
      sinks = cpg.call.nameExact("query", "execute", "executemany", "executescript", "raw").argument(1).l
    ),
    TaintRule(
      id = "custom.joern.taint.command-injection",
      score = "9.5",
      title = "OS Command Injection: untrusted user input flows into system command execution.",
      sinks = cpg.call.nameExact("exec", "execSync", "spawn", "spawnSync", "execFile", "system", "popen").argument(1).l
    ),
    TaintRule(
      id = "custom.joern.taint.code-injection",
      score = "9.5",
      title = "Code Injection: untrusted user input flows into dynamic code evaluation (eval/Function).",
      sinks = cpg.call.nameExact("eval", "Function", "Script", "runInNewContext", "runInThisContext").argument(1).l
    ),
    TaintRule(
      id = "custom.joern.taint.path-traversal",
      score = "7.5",
      title = "Path Traversal: untrusted user input flows directly into filesystem path operation.",
      sinks = cpg.call
        .nameExact("readFile", "readFileSync", "writeFile", "writeFileSync", "unlink", "unlinkSync", "sendFile", "createReadStream", "createWriteStream")
        .argument(1)
        .l
    ),
    TaintRule(
      id = "custom.joern.taint.ssrf",
      score = "7.5",
      title = "SSRF: untrusted user input flows into HTTP client URL argument.",
      sinks = cpg.call
        .code(".*\\b(axios(\\.get|\\.post|\\.put|\\.delete|\\.request)?|fetch|urllib\\.request\\.urlopen|requests\\.(get|post|put|delete|request))\\s*\\(.*")
        .argument(1)
        .l
    )
  )

  rules.foreach { rule =>
    if (rule.sinks.nonEmpty) {
      rule.sinks.reachableByFlows(sources).l.foreach { path =>
        val elems = path.elements
        if (elems.size >= 2) {
          val sinkNode = elems.last
          val file = sinkNode.location.filename
          val line = sinkNode.location.lineNumber.getOrElse(0)
          val func = sinkNode.location.methodShortName
          val flowTrace = elems
            .flatMap(n => n.location.lineNumber.map(ln => s"${n.location.filename}:$ln"))
            .distinct
            .mkString(" -> ")
          val cleanTitle = rule.title.replace("|", "/")
          println(s"JOERN_TAINT|${rule.score}|${rule.id}|$cleanTitle|$file|$line|$func|$flowTrace")
        }
      }
    }
  }
}
