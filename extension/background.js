/**
 * Фоновый скрипт: правый клик по выделенному тексту → «Check with Scam Guardian».
 *
 * Сам разбор здесь не делается — открываем попап с переданным текстом.
 * Данные никуда не уходят, только из вкладки в попап того же расширения.
 */

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: 'check-selection',
    title: 'Check with Scam Guardian',
    contexts: ['selection'],
  });
});

chrome.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId !== 'check-selection' || !info.selectionText) return;
  // Кладём выделенное во временное хранилище — попап заберёт при открытии.
  chrome.storage.session.set({ pendingText: info.selectionText }).then(() => {
    chrome.action.openPopup().catch(() => {
      // openPopup доступен не во всех сборках Chrome — тогда пользователь
      // откроет попап кликом по иконке, текст всё равно подхватится.
    });
  });
});
