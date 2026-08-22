# MVP-01 — İşletme Randevu SaaS

Bu proje, berber/güzellik salonu vb. işletmelere satılabilecek çok kullanıcılı bir randevu yönetim uygulamasının temiz başlangıç sürümüdür.

## Kurulum
1. Node.js 20+ kurulu olsun.
2. PowerShell'de proje klasörüne girin.
3. `npm install`
4. `npm start`
5. `http://localhost:3000`

İlk açılışta demo işletme hesabı oluşturabilirsiniz.

## Özellikler
- İşletme hesabı / giriş / çıkış
- Şifre değiştirme
- Dashboard
- Müşteri yönetimi
- Personel yönetimi
- Hizmet yönetimi
- Randevu oluşturma/düzenleme/iptal
- Personel takvimi
- Saat kapatma
- Çakışan randevu kontrolü
- Mobil uyumlu arayüz
- Her işletmenin verileri `user_id` ile izole edilir
- SQLite ile kolay kurulum

## Satış öncesi
Canlıya almadan önce HTTPS, kalıcı session store, PostgreSQL, yedekleme, e-posta/SMS/WhatsApp bildirimleri ve ödeme altyapısı eklenmesi önerilir.
