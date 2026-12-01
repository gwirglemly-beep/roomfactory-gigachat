// Выгрузка всех заявок из таблицы partner_requests в Excel (.xlsx).
// Запуск: node export-partner-requests.js output.xlsx
// Нужны те же переменные окружения, что у основного сервера: PGHOST, PGPORT,
// PGUSER, PGPASSWORD, PGDATABASE (взять из настроек приложения на Timeweb).
const XLSX = require('xlsx');
const { Pool } = require('pg');

const outPath = process.argv[2] || 'partner-requests.xlsx';

const pool = new Pool({
  host: process.env.PGHOST,
  port: process.env.PGPORT ? parseInt(process.env.PGPORT, 10) : 5432,
  user: process.env.PGUSER,
  password: process.env.PGPASSWORD,
  database: process.env.PGDATABASE,
  ssl: process.env.PGHOST ? { rejectUnauthorized: false } : false
});

async function main() {
  const { rows } = await pool.query(
    'SELECT id, created_at, company, name, phone, telegram, comment, consent_at, consent_version, status FROM partner_requests ORDER BY created_at DESC'
  );

  const sheetRows = rows.map((r) => ({
    'ID': r.id,
    'Дата заявки': r.created_at ? new Date(r.created_at).toLocaleString('ru-RU') : '',
    'Компания': r.company,
    'Имя': r.name,
    'Телефон': r.phone,
    'Telegram': r.telegram || '',
    'Комментарий': r.comment || '',
    'Согласие от': r.consent_at ? new Date(r.consent_at).toLocaleString('ru-RU') : '',
    'Версия согласия': r.consent_version,
    'Статус': r.status
  }));

  const sheet = XLSX.utils.json_to_sheet(sheetRows);
  sheet['!cols'] = [
    { wch: 6 }, { wch: 18 }, { wch: 24 }, { wch: 18 }, { wch: 16 },
    { wch: 18 }, { wch: 40 }, { wch: 18 }, { wch: 14 }, { wch: 10 }
  ];
  const book = XLSX.utils.book_new();
  XLSX.utils.book_append_sheet(book, sheet, 'Заявки');
  XLSX.writeFile(book, outPath);

  console.log('Готово: ' + rows.length + ' заявок записано в ' + outPath);
  await pool.end();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
