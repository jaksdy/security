<%@ page contentType="application/json; charset=UTF-8" import="java.sql.*" %><%@ include file="/WEB-INF/inc/api.jspf" %><%
  // 아이디 중복 확인 API — 회원가입 화면에서 호출
  // (아이디 존재 여부를 알려 주는 API 라 계정 목록 추측에 쓰일 수 있음: 대부분의 서비스가 감수하는 수준)
  String u = request.getParameter("username");
  if (u == null || !u.matches("[a-z0-9]{4,16}")) {
    out.print("{\"available\":false,\"message\":\"영문 소문자·숫자 4~16자로 입력해 주세요.\"}");
    return;
  }
  boolean taken;
  try (Connection c = db(); PreparedStatement ps = c.prepareStatement("SELECT 1 FROM members WHERE username = ?")) {
    ps.setString(1, u);
    try (ResultSet rs = ps.executeQuery()) { taken = rs.next(); }
  }
  out.print(taken ? "{\"available\":false,\"message\":\"이미 사용 중인 아이디입니다.\"}"
                  : "{\"available\":true,\"message\":\"사용할 수 있는 아이디입니다.\"}");
%>
