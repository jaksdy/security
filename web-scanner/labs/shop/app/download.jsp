<%@ page import="java.io.*, java.nio.file.*" %><%
  request.setCharacterEncoding("UTF-8");
  String f = request.getParameter("file");
  if (f == null || f.isEmpty()) { response.sendError(400); return; }

  // [의도된 약점 FD] "../" 를 한 번만 지움 → "....//" 처럼 쓰면 지운 뒤에 다시 "../" 가 됨
  f = f.replace("../", "");
  File file = new File("/usr/local/shop/files/" + f);
  if (!file.isFile()) { response.sendError(404); return; }

  out.clear();
  response.setContentType("application/octet-stream");
  response.setHeader("Content-Disposition", "attachment; filename=\"" + file.getName() + "\"");
  response.setContentLengthLong(file.length());
  try (OutputStream os = response.getOutputStream()) {
    Files.copy(file.toPath(), os);
  }
  out = pageContext.pushBody();
%>
