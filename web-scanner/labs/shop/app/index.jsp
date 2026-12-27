<%@ include file="/WEB-INF/inc/init.jspf" %>
<%
  List<String> best = new ArrayList<>(), fresh = new ArrayList<>();
  try (Connection c = db()) {
    try (PreparedStatement ps = c.prepareStatement(
             "SELECT id, category, name, price, orig_price FROM products ORDER BY (orig_price - price) / orig_price DESC, id LIMIT 4");
         ResultSet rs = ps.executeQuery()) {
      while (rs.next()) best.add(card(rs.getInt(1), rs.getString(2), rs.getString(3), rs.getInt(4), rs.getInt(5)));
    }
    try (PreparedStatement ps = c.prepareStatement(
             "SELECT id, category, name, price, orig_price FROM products ORDER BY id DESC LIMIT 8");
         ResultSet rs = ps.executeQuery()) {
      while (rs.next()) fresh.add(card(rs.getInt(1), rs.getString(2), rs.getString(3), rs.getInt(4), rs.getInt(5)));
    }
  }
%>
<%@ include file="/WEB-INF/inc/header.jspf" %>
<section class="hero">
  <a class="banner main" href="/list.jsp?cat=food">
    <span class="eyebrow">WINTER SALE · ~12/31</span>
    <h1>겨울 제철 먹거리<br>최대 30% 할인</h1>
    <p>감귤·고구마 산지 직송, 오늘 주문하면 내일 도착</p>
    <span class="cta">기획전 보러가기 →</span>
  </a>
  <div class="side">
    <a class="banner sub a" href="/list.jsp?cat=digital"><span class="eyebrow">디지털 위크</span><h3>스마트워치 19% ↓</h3><p>한정 수량 특가</p></a>
    <a class="banner sub b" href="/signup.jsp"><span class="eyebrow">WELCOME</span><h3>첫 구매 3,000원 쿠폰</h3><p>가입 즉시 지급</p></a>
  </div>
</section>

<nav class="quick" aria-label="바로가기">
  <a href="/list.jsp?cat=digital"><span class="q">🎧</span>디지털</a>
  <a href="/list.jsp?cat=fashion"><span class="q">👕</span>패션</a>
  <a href="/list.jsp?cat=food"><span class="q">🍊</span>신선식품</a>
  <a href="/list.jsp?cat=digital&sort=price"><span class="q">💸</span>최저가</a>
  <a href="/cart.jsp"><span class="q">🛒</span>장바구니</a>
  <a href="/notice.jsp"><span class="q">📢</span>공지사항</a>
</nav>

<h2 class="sec">오늘의 특가 <small>할인율 높은 순</small></h2>
<div class="grid"><% for (String h : best) out.print(h); %></div>

<h2 class="sec">새로 들어온 상품 <a class="more" href="/list.jsp?cat=digital">전체보기 ›</a></h2>
<div class="grid"><% for (String h : fresh) out.print(h); %></div>
<%@ include file="/WEB-INF/inc/footer.jspf" %>
