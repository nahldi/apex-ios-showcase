import { useEffect, useRef, useState } from 'react';
import {
  FlatList, KeyboardAvoidingView, Platform, Pressable, StyleSheet, Text, TextInput, View,
} from 'react-native';

export interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  text: string;
  error?: string | null;
  streaming?: boolean;
}

export function Chat({
  title,
  messages,
  streaming,
  onSend,
  onStop,
  onBack,
}: {
  title: string;
  messages: ChatMessage[];
  streaming: boolean;
  onSend: (text: string) => void;
  onStop: () => void;
  onBack: () => void;
}) {
  const [draft, setDraft] = useState('');
  const listRef = useRef<FlatList<ChatMessage>>(null);

  // Keep the newest turn visible as tokens stream in.
  useEffect(() => {
    if (messages.length) listRef.current?.scrollToEnd({ animated: true });
  }, [messages.length, messages[messages.length - 1]?.text]);

  function submit() {
    const text = draft.trim();
    if (!text) return;
    onSend(text);
    setDraft('');
  }

  return (
    <KeyboardAvoidingView style={styles.root} behavior={Platform.OS === 'ios' ? 'padding' : undefined}>
      <View style={styles.header}>
        <Pressable onPress={onBack} hitSlop={12}><Text style={styles.back}>‹</Text></Pressable>
        <Text style={styles.title} numberOfLines={1}>{title}</Text>
      </View>
      <FlatList
        ref={listRef}
        data={messages}
        keyExtractor={(m) => m.id}
        contentContainerStyle={styles.list}
        renderItem={({ item }) => (
          <View style={[styles.bubble, item.role === 'user' ? styles.user : styles.assistant]}>
            {!!item.error && <Text style={styles.error}>{item.error}</Text>}
            <Text style={styles.text}>{item.text}{item.streaming ? '▌' : ''}</Text>
          </View>
        )}
      />
      <View style={styles.composer}>
        <TextInput
          style={styles.input}
          value={draft}
          onChangeText={setDraft}
          placeholder="Message"
          placeholderTextColor="#6f6a63"
          multiline
        />
        {streaming ? (
          <Pressable style={[styles.send, styles.stop]} onPress={onStop}><Text style={styles.sendText}>■</Text></Pressable>
        ) : (
          <Pressable style={styles.send} onPress={submit}><Text style={styles.sendText}>↑</Text></Pressable>
        )}
      </View>
    </KeyboardAvoidingView>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: '#100f0d' },
  header: { flexDirection: 'row', alignItems: 'center', gap: 10, paddingHorizontal: 16, paddingBottom: 10 },
  back: { color: '#e0a33c', fontSize: 30, lineHeight: 32, width: 24 },
  title: { color: '#f5efe6', fontSize: 17, fontWeight: '600', flex: 1 },
  list: { padding: 16, gap: 10 },
  bubble: { borderRadius: 14, paddingHorizontal: 14, paddingVertical: 10, maxWidth: '88%' },
  user: { alignSelf: 'flex-end', backgroundColor: '#241f19' },
  assistant: { alignSelf: 'flex-start', backgroundColor: '#171512' },
  text: { color: '#f5efe6', fontSize: 15, lineHeight: 21 },
  error: { color: '#e5714f', fontSize: 13, marginBottom: 4 },
  composer: { flexDirection: 'row', alignItems: 'flex-end', gap: 8, padding: 12, borderTopWidth: 1, borderTopColor: '#1e1b17' },
  input: {
    flex: 1, maxHeight: 140, backgroundColor: '#1a1815', borderColor: '#2b2823', borderWidth: 1,
    borderRadius: 14, paddingHorizontal: 14, paddingVertical: 10, color: '#f5efe6', fontSize: 15,
  },
  send: { width: 44, height: 44, borderRadius: 22, backgroundColor: '#e0a33c', alignItems: 'center', justifyContent: 'center' },
  stop: { backgroundColor: '#e5714f' },
  sendText: { color: '#100f0d', fontSize: 18, fontWeight: '700' },
});
