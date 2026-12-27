<%@ include file="/WEB-INF/inc/init.jspf" %>
<%!
  static String p(javax.servlet.http.HttpServletRequest r, String k) {
    String v = r.getParameter(k);
    return v == null ? "" : v.trim();
  }
%>
<%
  if (loginNo != null) { response.sendRedirect("/mypage.jsp"); return; }
  String error = null;
  String username = p(request, "username"), name = p(request, "name"), email = p(request, "email"), phone = p(request, "phone");

  if ("POST".equals(request.getMethod())) {
    String password = request.getParameter("password");
    String password2 = request.getParameter("password2");
    // [의도된 약점 AC-권한상승] 관리자 화면의 '회원 등록'과 같은 처리 코드를 재사용해서 role 을 그대로 받음.
    //   화면에는 role 칸이 없으니 괜찮다고 생각한 경우 → 요청에 role=ADMIN 을 붙이면 관리자 계정이 만들어짐
    String role = p(request, "role");
    if (role.isEmpty()) role = "USER";

    if (!username.matches("[a-z0-9]{4,16}")) error = "아이디는 영문 소문자·숫자 4~16자로 입력해 주세요.";
    // 비밀번호 정책: 길이만 확인 (영문·숫자·특수문자 조합은 확인 안 함)
    else if (password == null || password.length() < 8) error = "비밀번호는 8자 이상이어야 합니다.";
    else if (!password.equals(password2)) error = "비밀번호 확인이 일치하지 않습니다.";
    else if (name.isEmpty() || name.length() > 20) error = "이름을 입력해 주세요.";
    else if (!email.matches("[^@\\s]+@[^@\\s]+\\.[^@\\s]+")) error = "이메일 형식이 올바르지 않습니다.";
    else if (!phone.matches("01[0-9]-?\\d{3,4}-?\\d{4}")) error = "휴대폰 번호 형식이 올바르지 않습니다.";
    else if (!"on".equals(request.getParameter("agreeTerms")) || !"on".equals(request.getParameter("agreePrivacy")))
      error = "필수 약관에 동의해 주세요.";
    else {
      try (Connection c = db();
           PreparedStatement ps = c.prepareStatement(
               "INSERT INTO members (username, password, name, email, phone, role) VALUES (?, SHA2(?, 256), ?, ?, ?, ?)")) {
        ps.setString(1, username); ps.setString(2, password); ps.setString(3, name);
        ps.setString(4, email); ps.setString(5, phone); ps.setString(6, role);
        ps.executeUpdate();
        response.sendRedirect("/login.jsp?joined=1");
        return;
      } catch (SQLIntegrityConstraintViolationException e) {
        error = "이미 사용 중인 아이디입니다.";
      }
    }
  }
%>
<%@ include file="/WEB-INF/inc/header.jspf" %>
<div class="panel auth">
  <h1>회원가입</h1>
  <p class="sub">지금 가입하면 첫 구매 <b style="color:var(--brand)">3,000원 쿠폰</b>을 드려요</p>
<% if (error != null) { %><p class="err"><%= esc(error) %></p><% } %>
  <form action="/signup.jsp" method="post" id="join" novalidate>
    <div class="field">
      <label for="username">아이디</label>
      <div class="inline"><input id="username" name="username" value="<%= esc(username) %>" maxlength="16" autocomplete="username"><button type="button" class="btn sec sm" id="dup">중복확인</button></div>
      <span class="hint" id="dup-msg">영문 소문자·숫자 4~16자</span>
    </div>
    <div class="field">
      <label for="password">비밀번호</label>
      <input id="password" type="password" name="password" autocomplete="new-password">
      <span class="hint">8자 이상</span>
    </div>
    <div class="field">
      <label for="password2">비밀번호 확인</label>
      <input id="password2" type="password" name="password2" autocomplete="new-password">
    </div>
    <div class="field"><label for="name">이름</label><input id="name" name="name" value="<%= esc(name) %>" maxlength="20"></div>
    <div class="field"><label for="email">이메일</label><input id="email" type="email" name="email" value="<%= esc(email) %>"></div>
    <div class="field"><label for="phone">휴대폰</label><input id="phone" type="tel" name="phone" value="<%= esc(phone) %>" placeholder="010-0000-0000"></div>
    <div class="agree">
      <label class="all"><input type="checkbox" id="agree-all"> 전체 동의</label>
      <label><input type="checkbox" name="agreeTerms"> [필수] 이용약관 동의</label>
      <label><input type="checkbox" name="agreePrivacy"> [필수] 개인정보 수집·이용 동의</label>
      <label><input type="checkbox" name="agreeMarketing"> [선택] 마케팅 정보 수신 동의</label>
    </div>
    <button class="btn pri">가입하기</button>
  </form>
  <p class="alt">이미 회원이신가요? <a href="/login.jsp">로그인</a></p>
</div>
<script>
$(function () {
  $("#agree-all").on("change", function () { $(".agree input[name]").prop("checked", this.checked); });
  $("#dup").on("click", function () {
    var id = $("#username").val();
    // 아이디 중복 확인 API (GET /api/check_id.jsp?username=...)
    $.getJSON("/api/check_id.jsp", { username: id }, function (r) {
      $("#dup-msg").text(r.message).attr("class", "hint " + (r.available ? "ok" : "bad"));
    });
  });
});
</script>
<%@ include file="/WEB-INF/inc/footer.jspf" %>
