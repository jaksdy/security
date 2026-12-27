<%@ include file="/WEB-INF/inc/init.jspf" %>
<%
  int id;
  try {
    id = Integer.parseInt(request.getParameter("id"));   // 숫자만 허용 → SQL·경로 주입 차단
  } catch (Exception e) {
    response.sendError(404);
    return;
  }
  String name = null, descr = null, cat = null;
  int price = 0, orig = 0, stock = 0;
  double avg = 0;
  List<String[]> reviews = new ArrayList<>();
  try (Connection c = db()) {
    try (PreparedStatement ps = c.prepareStatement(
        "SELECT name, price, orig_price, stock, descr, category FROM products WHERE id = ?")) {
      ps.setInt(1, id);
      try (ResultSet rs = ps.executeQuery()) {
        if (rs.next()) { name = rs.getString(1); price = rs.getInt(2); orig = rs.getInt(3); stock = rs.getInt(4);
                         descr = rs.getString(5); cat = rs.getString(6); }
      }
    }
    try (PreparedStatement ps = c.prepareStatement(
        "SELECT m.name, r.rating, r.content, DATE_FORMAT(r.created, '%Y.%m.%d') FROM reviews r "
        + "JOIN members m ON m.id = r.member_id WHERE r.product_id = ? ORDER BY r.id DESC")) {
      ps.setInt(1, id);
      try (ResultSet rs = ps.executeQuery()) {
        while (rs.next()) {
          reviews.add(new String[]{rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4)});
          avg += rs.getInt(2);
        }
      }
    }
  }
  if (name == null) { response.sendError(404); return; }
  if (!reviews.isEmpty()) avg /= reviews.size();
  java.time.LocalDate arrive = java.time.LocalDate.now().plusDays(1);
%>
<%@ include file="/WEB-INF/inc/header.jspf" %>
<p class="crumbs">홈 › <a href="/list.jsp?cat=<%= cat %>"><%= CATS.get(cat) %></a></p>
<section class="detail">
  <%= thumb(id, cat, true) %>
  <div>
    <h1><%= esc(name) %></h1>
    <div class="stars"><%= "★★★★★".substring(0, (int) Math.round(avg)) %><%= "☆☆☆☆☆".substring(0, 5 - (int) Math.round(avg)) %><span><%= String.format("%.1f", avg) %> · 리뷰 <%= reviews.size() %>개</span></div>
    <div class="priceblk">
<% if (orig > price) { %>      <p class="org"><%= num(orig) %>원</p><% } %>
      <p class="pr"><% if (orig > price) { %><em><%= Math.round((orig - price) * 100.0 / orig) %>%</em><% } %><b><%= num(price) %></b>원</p>
    </div>
    <dl class="rows">
      <dt>배송</dt><dd><span class="blue">내일(<%= arrive.getMonthValue() %>/<%= arrive.getDayOfMonth() %>) 도착 보장</span> · <%= price >= 30000 ? "무료배송" : "배송비 3,000원" %></dd>
      <dt>재고</dt><dd><%= stock %>개 남음</dd>
      <dt>상품 정보</dt><dd><%= esc(descr) %></dd>
    </dl>
    <form class="buy" action="/order_new.jsp" method="post">
      <input type="hidden" name="productId" value="<%= id %>">
      <div class="qty"><button type="button" data-d="-1" aria-label="수량 빼기">−</button><input name="qty" value="1" inputmode="numeric" aria-label="수량"><button type="button" data-d="1" aria-label="수량 더하기">+</button></div>
      <details class="ship" <%= loginNo != null ? "" : "hidden" %>>
        <summary>배송지 입력 후 바로 구매</summary>
        <input name="receiver" placeholder="받는 분" value="<%= esc(loginName) %>">
        <input name="address" placeholder="주소">
        <input name="phone" placeholder="연락처 (010-0000-0000)">
      </details>
      <div class="btns">
        <button type="button" class="btn sec" id="add-cart" data-id="<%= id %>">장바구니 담기</button>
        <button class="btn pri">바로 구매</button>
      </div>
    </form>
  </div>
</section>

<section class="reviews">
  <h2>상품 리뷰 <small style="color:#9a9fa8;font-weight:400"><%= reviews.size() %></small></h2>
<% for (String[] r : reviews) { int st = Integer.parseInt(r[1]); %>
  <div class="review">
    <div class="who"><span class="st"><%= "★★★★★".substring(0, st) %></span><b><%= esc(r[0]) %></b><%= r[3] %></div>
    <%-- [의도된 약점 XS-저장형] 줄바꿈을 살리려고 <br> 로 바꾸면서 이스케이프를 빠뜨림 --%>
    <div><%= r[2].replace("\n", "<br>") %></div>
  </div>
<% } %>
<% if (loginNo != null) { %>
  <form class="rform" action="/review_write.jsp" method="post">
    <input type="hidden" name="productId" value="<%= id %>">
    <textarea name="content" rows="3" placeholder="상품은 어떠셨나요? 솔직한 리뷰를 남겨 주세요."></textarea>
    <div class="rowr">
      <label>별점 <select name="rating"><option>5</option><option>4</option><option>3</option><option>2</option><option>1</option></select></label>
      <button class="btn pri sm">리뷰 등록</button>
    </div>
  </form>
<% } else { %>
  <p class="review"><a href="/login.jsp?returnUrl=/product.jsp?id=<%= id %>" style="color:var(--brand);font-weight:700">로그인</a> 후 리뷰를 작성할 수 있습니다.</p>
<% } %>
</section>

<script>
$(function () {
  $(".qty button").on("click", function () {
    var $i = $(".qty input"), v = (parseInt($i.val(), 10) || 1) + parseInt($(this).data("d"), 10);
    $i.val(Math.max(1, Math.min(10, v)));
  });
  $("#add-cart").on("click", function () {
    $.post("/api/cart.jsp", { action: "add", productId: $(this).data("id"), qty: $(".qty input").val() }, function (r) {
      if (r.ok) { $("#cart-n").text(r.count).prop("hidden", false); toast("장바구니에 담았습니다."); }
      else toast(r.message || "담지 못했습니다.");
    }, "json");
  });
  $(".buy").on("submit", function (e) {
    var $s = $(".ship");
    if ($s.prop("hidden")) { e.preventDefault(); location.href = "/login.jsp?returnUrl=/product.jsp?id=<%= id %>"; return; }
    if (!$s.prop("open")) { e.preventDefault(); $s.prop("open", true); $s.find("input[name=address]").focus(); }
  });
  function toast(t) { $("<div class='toast'>").text(t).appendTo("body").delay(1600).fadeOut(300, function () { $(this).remove(); }); }
});
</script>
<%@ include file="/WEB-INF/inc/footer.jspf" %>
