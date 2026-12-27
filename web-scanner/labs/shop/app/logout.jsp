<%@ include file="/WEB-INF/inc/init.jspf" %>
<%
  session.invalidate();   // 서버 쪽 세션까지 끊음 → 예전 쿠키로 재사용 불가
  response.sendRedirect("/index.jsp");
%>
