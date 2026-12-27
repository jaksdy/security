-- JW SHOP 초기 데이터 (컨테이너 첫 실행 때 한 번만 실행됨)
SET NAMES utf8mb4;

CREATE TABLE members (
  id        INT AUTO_INCREMENT PRIMARY KEY,
  username  VARCHAR(30)  NOT NULL UNIQUE,
  password  CHAR(64)     NOT NULL,           -- SHA-256 (솔트 없음)
  name      VARCHAR(30)  NOT NULL,
  email     VARCHAR(100) NOT NULL,
  phone     VARCHAR(20)  NOT NULL,
  role      VARCHAR(10)  NOT NULL DEFAULT 'USER'
) DEFAULT CHARSET=utf8mb4;

CREATE TABLE products (
  id        INT AUTO_INCREMENT PRIMARY KEY,
  category  VARCHAR(20)  NOT NULL,
  name      VARCHAR(100) NOT NULL,
  price     INT          NOT NULL,           -- 판매가
  orig_price INT         NOT NULL,           -- 정가 (할인율 표시용)
  stock     INT          NOT NULL,
  descr     TEXT         NOT NULL
) DEFAULT CHARSET=utf8mb4;

CREATE TABLE orders (
  no         INT AUTO_INCREMENT PRIMARY KEY,
  member_id  INT          NOT NULL,
  product_id INT          NOT NULL,
  qty        INT          NOT NULL,
  total      INT          NOT NULL,
  receiver   VARCHAR(30)  NOT NULL,
  address    VARCHAR(200) NOT NULL,
  phone      VARCHAR(20)  NOT NULL,
  created    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
) DEFAULT CHARSET=utf8mb4;

CREATE TABLE reviews (
  id         INT AUTO_INCREMENT PRIMARY KEY,
  product_id INT          NOT NULL,
  member_id  INT          NOT NULL,
  rating     INT          NOT NULL,
  content    TEXT         NOT NULL,
  created    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
) DEFAULT CHARSET=utf8mb4;

-- 연습용 공개 계정 (labs/scope.shop.yaml 에서 사용)
INSERT INTO members (username, password, name, email, phone, role) VALUES
 ('user1', SHA2('user1234!', 256), '김하늘', 'sky@example.com',  '010-1111-2222', 'USER'),
 ('user2', SHA2('user2345!', 256), '이바다', 'sea@example.com',  '010-3333-4444', 'USER'),
 ('admin', SHA2('admin1234!', 256), '관리자', 'admin@example.com', '010-0000-0000', 'ADMIN');

INSERT INTO products (category, name, price, orig_price, stock, descr) VALUES
 ('digital', '무선 이어폰 H1',        59000,  79000, 30, '노이즈 캔슬링, 최대 24시간 재생'),
 ('digital', '보조배터리 10000mAh',   21000,  25000, 80, 'C타입 고속 충전 지원'),
 ('digital', '기계식 키보드 갈축',    89000,  89000, 12, '텐키리스, 한글 각인'),
 ('fashion', '오버핏 맨투맨',          32000,  45000, 50, '면 100%, 남녀공용'),
 ('fashion', '데일리 캔버스 백',      27000,  34000, 40, '노트북 수납 가능'),
 ('fashion', '방한 니트 장갑',         9900,  12900, 100, '터치스크린 사용 가능'),
 ('food',    '제주 감귤 3kg',         18900,  24900, 60, '산지 직송, 당도 선별'),
 ('food',    '유기농 현미 4kg',       24000,  24000, 25, '2026년 햅쌀'),
 ('food',    '콜드브루 원액 1L',      15900,  19800, 45, '물이나 우유에 1:4로 희석'),
 ('digital', '스마트워치 S2',        129000, 159000, 18, '심박·수면 측정, 방수 5ATM'),
 ('fashion', '경량 패딩 조끼',         39000,  59000, 35, '겨울 이너로 좋은 경량 충전재'),
 ('food',    '국산 꿀 고구마 5kg',     21900,  27900, 50, '해남 황토밭 고구마');

-- 리뷰 1~3, 주문 1~3 은 기본 데이터 (labs/reset_shop.py 가 이보다 큰 번호만 지움)
INSERT INTO reviews (product_id, member_id, rating, content) VALUES
 (1, 1, 5, '음질 좋아요.\n배송도 빨랐습니다.'),
 (1, 2, 4, '가격 대비 만족'),
 (7, 2, 5, '달고 맛있어요');

INSERT INTO orders (member_id, product_id, qty, total, receiver, address, phone) VALUES
 (1, 1, 1, 59000, '김하늘', '서울시 마포구 하늘로 12, 101동 1001호', '010-1111-2222'),
 (1, 7, 2, 37800, '김하늘', '서울시 마포구 하늘로 12, 101동 1001호', '010-1111-2222'),
 (2, 4, 1, 32000, '이바다', '부산시 해운대구 바다로 34, 3층',       '010-3333-4444');
