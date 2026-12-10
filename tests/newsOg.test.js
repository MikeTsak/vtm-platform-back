// back/tests/newsOg.test.js — Open Graph metadata endpoint for Discord/social crawlers
const { setupTestDatabase, getTestPool, truncateAll } = require('./setup/testDb');
const { buildTestApp } = require('./setup/testApp');
const { registerUser } = require('./setup/helpers');

let pool, app, author;

const insertEntry = async (fields) => (await pool.query('INSERT INTO news_entries SET ?', [{
  author_id: author.user.id,
  type: 'news',
  title: 'Default Headline',
  body: '<p>Body text</p>',
  theme: 'ALPHA',
  is_private: 0,
  published_at: new Date(),
  ...fields,
}]))[0].insertId;

beforeAll(async () => {
  await setupTestDatabase();
  pool = getTestPool();
  await truncateAll();
  app = buildTestApp(pool);
  await app.ready();
  author = await registerUser(app, { displayName: 'Secret Author' });
});

afterAll(async () => {
  if (app) await app.close();
});

describe('GET /api/news/og/:id', () => {
  it('renders article OG tags with outlet name, hero image, and no real author leak', async () => {
    const id = await insertEntry({
      title: 'ΤΡΑΓΩΔΙΑ ΣΤΟ ΑΛΣΟΣ & "TEST" <script>',
      subtitle: 'Συγκλονιστικές αποκαλύψεις',
      journalist_name: 'Χελώνη Διάκου',
      media_url: 'https://img.miketsak.gr/article26.webp',
      theme: 'ALPHA',
    });

    const res = await app.inject({ method: 'GET', url: `/api/news/og/${id}` });
    expect(res.statusCode).toBe(200);
    expect(res.headers['content-type']).toMatch(/text\/html/);
    expect(res.headers['cache-control']).toContain('max-age=300');
    expect(res.body).toContain('<meta property="og:site_name" content="Alpha News" />');
    expect(res.body).toContain('<meta property="og:title" content="ΤΡΑΓΩΔΙΑ ΣΤΟ ΑΛΣΟΣ &amp; &quot;TEST&quot; &lt;script&gt;" />');
    expect(res.body).toContain('<meta property="og:description" content="Συγκλονιστικές αποκαλύψεις" />');
    expect(res.body).toContain('<meta property="og:image" content="https://img.miketsak.gr/article26.webp" />');
    expect(res.body).toContain('<meta name="twitter:card" content="summary_large_image" />');
    expect(res.body).toContain(`/news/${id}`);
    expect(res.body).toContain('Χελώνη Διάκου');
    expect(res.body).not.toContain('Secret Author');
  });

  it('strips HTML from body when subtitle is missing and falls back to site logo when media is absent or video', async () => {
    const id = await insertEntry({
      title: 'Video Article',
      subtitle: null,
      body: '<p>Πρώτη γραμμή &amp; <strong>δεύτερη</strong></p>',
      media_url: 'https://img.miketsak.gr/clip.mp4',
      theme: 'SKAI',
    });

    const res = await app.inject({ method: 'GET', url: `/api/news/og/${id}` });
    expect(res.statusCode).toBe(200);
    expect(res.body).toContain('<meta property="og:site_name" content="SKAI.gr" />');
    expect(res.body).toContain('<meta property="og:description" content="Πρώτη γραμμή &amp; δεύτερη" />');
    expect(res.body).toContain('/img/ATT-logo(1).webp" />');
    expect(res.body).toContain('<meta name="twitter:card" content="summary" />');
  });

  it('uses court announcement canonical URL for public decrees', async () => {
    const id = await insertEntry({
      type: 'announcement',
      title: 'Περί της Κατάρας',
      body: '<p>Επίσημη ανακοίνωση</p>',
      theme: 'Neutral',
    });

    const res = await app.inject({ method: 'GET', url: `/api/news/og/${id}` });
    expect(res.statusCode).toBe(200);
    expect(res.body).toContain('<meta property="og:site_name" content="Athens Through Time Court" />');
    expect(res.body).toContain(`/court/announcements/${id}`);
  });

  it('returns 404 for private entries, rumors, and invalid IDs without leaking content', async () => {
    const privId = await insertEntry({ is_private: 1, title: 'Secret Draft Title' });
    const rumorId = await insertEntry({ theme: 'RUMOR', title: 'Secret Rumor Title' });

    for (const url of [`/api/news/og/${privId}`, `/api/news/og/${rumorId}`, '/api/news/og/abc', '/api/news/og/999999']) {
      const res = await app.inject({ method: 'GET', url });
      expect(res.statusCode).toBe(404);
      expect(res.body).not.toContain('Secret Draft Title');
      expect(res.body).not.toContain('Secret Rumor Title');
    }
  });
});
