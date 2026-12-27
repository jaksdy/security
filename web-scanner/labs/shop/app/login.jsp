<%@ include file="/WEB-INF/inc/init.jspf" %>
<%
  String returnUrl = request.getParameter("returnUrl");
  if (returnUrl == null || returnUrl.isEmpty()) returnUrl = "/index.jsp";
  String error = null;
  String username = "";

  if ("POST".equals(request.getMethod())) {
    username = request.getParameter("username");
    String password = request.getParameter("password");
    try (Connection c = db();
         PreparedStatement ps = c.prepareStatement(
             "SELECT id, name, role FROM members WHERE username = ? AND password = SHA2(?, 256)")) {
      ps.setString(1, username);
      ps.setString(2, password);
      try (ResultSet rs = ps.executeQuery()) {
        if (rs.next()) {
          // 세션 고정 방지: 로그인 성공 시 세션을 새로 만든다 (장바구니는 옮겨 줌)
          Object keep = session.getAttribute("cart");
          session.invalidate();
          HttpSession s = request.getSession(true);
          s.setAttribute("memberId", rs.getInt("id"));
          s.setAttribute("memberName", rs.getString("name"));
          s.setAttribute("role", rs.getString("role"));
          if (keep != null) s.setAttribute("cart", keep);
          // [의도된 약점 OW-OR] 외부 주소를 막으려고 http 로 시작하는 것만 거름 → //다른사이트 는 통과
          if (returnUrl.startsWith("http")) returnUrl = "/index.jsp";
          response.sendRedirect(returnUrl);
          return;
        }
      }
    }
    error = "아이디 또는 비밀번호가 올바르지 않습니다.";
  }
  boolean joined = "1".equals(request.getParameter("joined"));
%>
<%@ include file="/WEB-INF/inc/header.jspf" %>
<div class="panel auth">
  <h1>로그인</h1>
  <p class="sub">JW SHOP 회원이 되시면 더 많은 혜택을 받을 수 있어요</p>
<% if (joined) { %><p class="okmsg">회원가입이 완료되었습니다. 로그인해 주세요.</p><% } %>
<% if (error != null) { %><p class="err"><%= error %></p><% } %>
  <form action="/login.jsp" method="post">
    <input type="hidden" name="returnUrl" value="<%= esc(returnUrl) %>">
    <div class="field"><label for="u">아이디</label><input id="u" name="username" value="<%= esc(username) %>" autocomplete="username"></div>
    <div class="field"><label for="p">비밀번호</label><input id="p" type="password" name="password" autocomplete="current-password"></div>
    <button class="btn pri">로그인</button>
  </form>
  <p class="alt">아직 회원이 아니신가요? <a href="/signup.jsp">회원가입</a></p>
  <p class="alt" style="color:#9a9fa8">실습 계정: user1 / user1234!</p>
</div>
<%@ include file="/WEB-INF/inc/footer.jspf" %>
